"""Dashboard integration tests using in-process Socket.IO clients and fake traffic."""

import hashlib
import os
import tempfile
import threading
import time
import unittest
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

import numpy as np
from flask import Flask

os.environ.setdefault('SECRET_KEY', 'test-secret')
os.environ.setdefault('PASSWORD_PEPPER', 'test-pepper')
os.environ.setdefault('FORCE_HTTPS', 'False')

import app_dashboard as dashboard
import app_start_login_register as auth


class DashboardSocketTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, SECRET_KEY='test-secret')
        self.app.register_blueprint(dashboard.dashboard_routes)
        self.enterContext(patch.dict(vars(dashboard.socketio)))
        dashboard.socketio.init_app(self.app, async_mode='threading')
        self.enterContext(patch.object(auth, 'session_store', {}))
        self.enterContext(patch.object(dashboard, 'simulations', []))
        self.enterContext(patch.object(dashboard, '_pending_starts', {}))
        self.resources = self.enterContext(patch.object(dashboard, 'load_simulation_resources'))
        self.resources.return_value = (*[MagicMock() for _ in range(5)], ([0], [1]))
        for token in ('alice', 'bob'):
            auth.store_session(token, token + '@example.com', 'user', time.time() + 600)

    def connect(self, token):
        client = self.app.test_client()
        client.set_cookie('logged_in', token, httponly=True)
        socket = dashboard.socketio.test_client(self.app, flask_test_client=client)
        self.addCleanup(lambda: socket.disconnect() if socket.is_connected() else None)
        return socket

    def test_denies_unauthenticated_connections_and_revoked_commands(self):
        self.assertFalse(self.connect('unknown').is_connected())
        alice = self.connect('alice')
        self.assertTrue(alice.is_connected())
        auth.remove_session('alice')
        alice.emit('start_simulation')
        self.assertFalse(alice.is_connected())
        self.resources.assert_not_called()

    def test_only_start_loads_resources_and_errors_are_private(self):
        client = self.app.test_client()
        client.set_cookie('logged_in', 'alice')
        self.assertEqual(client.get('/dashboard').status_code, 200)
        history = client.get('/received_data')
        self.assertEqual(history.status_code, 200)
        self.assertIn(b'No traffic received yet', history.data)
        self.assertIn(b'alice@example.com', history.data)
        self.assertNotIn(b'datatable.js', history.data)
        alice, bob = self.connect('alice'), self.connect('bob')
        alice.get_received()
        bob.get_received()
        alice.emit('stop_simulation')
        self.assertEqual(alice.get_received()[0]['args'], [{'status': 'stopped'}])
        alice.emit('reset_data')
        self.assertEqual(alice.get_received()[0]['args'], [{'status': 'reset'}])
        self.resources.assert_not_called()

        self.resources.side_effect = RuntimeError('private details')
        with self.assertLogs(dashboard.logger, level='ERROR'):
            alice.emit('start_simulation')
        self.resources.assert_called_once()
        starting, event = alice.get_received()
        self.assertEqual(starting['args'], [{'status': 'starting'}])
        self.assertEqual(event['args'][0]['status'], 'error')
        self.assertNotIn('private details', event['args'][0]['message'])
        self.assertEqual(bob.get_received(), [])
        self.assertIsNone(dashboard.map_uuid_to_simulation('alice'))

    def test_second_tab_cancels_cold_start_before_a_worker_can_run(self):
        for command, status in (('stop_simulation', 'stopped'), ('reset_data', 'reset')):
            with self.subTest(command=command), ThreadPoolExecutor(max_workers=1) as pool:
                loading, release = threading.Event(), threading.Event()

                def load():
                    loading.set()
                    if not release.wait(5):
                        raise TimeoutError('resource load was never released')
                    return self.resources.return_value

                self.resources.reset_mock()
                self.resources.side_effect = load
                first = self.connect('alice')
                first.get_received()
                with patch.object(dashboard, 'start_user_simulation') as start_worker:
                    future = pool.submit(first.emit, 'start_simulation')
                    try:
                        self.assertTrue(loading.wait(3))
                        second = self.connect('alice')
                        for tab in (first, second):
                            self.assertEqual(tab.get_received()[0]['args'], [{'status': 'starting'}])
                        second.emit('start_simulation')
                        self.assertEqual(second.get_received()[0]['args'], [{'status': 'starting'}])
                        second.emit(command)
                        for tab in (first, second):
                            self.assertEqual(tab.get_received()[0]['args'], [{'status': status}])
                    finally:
                        release.set()
                    future.result(timeout=3)
                    self.resources.assert_called_once()
                    start_worker.assert_not_called()
                    self.assertIsNone(dashboard.map_uuid_to_simulation('alice'))
                    for tab in (first, second):
                        self.assertEqual(tab.get_received(), [])
                        tab.disconnect()

    def test_history_contains_only_rows_from_the_current_session(self):
        client = self.app.test_client()
        client.set_cookie('logged_in', 'alice')
        for token, service in [('alice', 'alice-service'), ('bob', 'bob-service')]:
            simulator = dashboard.initialize_simulation(token)['data_simulator']
            simulator.last_120_rows.append({'timestamp': '01:02:03', 'service': service})
            simulator.last_120_rows.append({'timestamp': '01:02:04', 'service': service})
        page = client.get('/received_data')
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'id="data-table"', page.data)
        self.assertLess(page.data.index(b'01:02:04'), page.data.index(b'01:02:03'))
        self.assertIn(b'alice-service', page.data)
        self.assertNotIn(b'bob-service', page.data)

    def test_model_download_matches_the_displayed_checksum_and_handles_missing_files(self):
        client = self.app.test_client()
        client.set_cookie('logged_in', 'alice')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'checkpoint.pth'
            with patch.object(dashboard, 'model_file_path', str(path)):
                self.assertEqual(client.get('/download_model').status_code, 404)
                with self.assertLogs(dashboard.logger, level='WARNING'):
                    page = client.get('/model_evaluation')
                self.assertIn(b'The model file is unavailable.', page.data)
                self.assertNotIn(b'/download_model', page.data)
                path.write_bytes(b'fake checkpoint')
                with client.get('/download_model') as response:
                    self.assertEqual(response.status_code, 200)
                    self.assertIn('attachment', response.headers['Content-Disposition'])
                    digest = hashlib.sha256(response.data).hexdigest()
                page = client.get('/model_evaluation')
                self.assertIn(digest, page.get_data(as_text=True))
                self.assertIn(b'alice@example.com', page.data)
                self.assertIn(b'/download_model', page.data)
        self.resources.assert_not_called()

    def test_status_is_private_and_a_new_tab_receives_the_running_state(self):
        alice, bob = self.connect('alice'), self.connect('bob')
        self.assertEqual(alice.get_received()[0]['args'], [{'status': 'stopped'}])
        bob.get_received()
        simulation = dashboard.initialize_simulation('alice')
        simulation['data_simulator'].simulate_incoming_data = lambda stop: stop.wait(5)
        self.addCleanup(dashboard.stop_user_simulation, simulation)
        alice.emit('start_simulation')
        self.assertEqual(alice.get_received()[0]['args'], [{'status': 'started'}])
        simulation['data_simulator'].normal_count = 8
        simulation['data_simulator'].bad_count = 2
        tab = self.connect('alice')
        self.assertEqual(tab.get_received()[0]['args'], [
            {'status': 'started', 'normal_count': 8, 'bad_count': 2}
        ])
        self.assertEqual(alice.get_received(), [])
        tab.emit('stop_simulation')
        for client in (alice, tab):
            self.assertEqual(client.get_received()[0]['args'], [{'status': 'stopped'}])
        self.assertEqual(bob.get_received(), [])

    def test_worker_updates_stay_in_the_session_and_end_on_logout(self):
        alice, bob = self.connect('alice'), self.connect('bob')
        alice.get_received()
        bob.get_received()
        simulator = dashboard.initialize_simulation('alice')['data_simulator']
        simulator.label_enc.inverse_transform.return_value = ['normal.']
        for field in ('protocol_type', 'service', 'flag'):
            simulator.le_encoders[field].inverse_transform.return_value = ['mock']
        simulator.get_random_row = Mock(return_value=(None, defaultdict(int)))
        simulator.predict_label = Mock(return_value='normal.')
        stop = threading.Event()
        simulator.update_last_120_rows = Mock(side_effect=lambda *_: stop.set())
        simulator.simulate_incoming_data(stop)
        event, = alice.get_received()
        self.assertEqual(event['name'], 'update_data')
        self.assertEqual(event['args'][0]['normal_count'], 1)
        self.assertNotIn('uuid', event['args'][0])
        self.assertEqual(bob.get_received(), [])

        auth.remove_session('alice')
        stop.clear()
        simulator.simulate_incoming_data(stop)
        simulator.get_random_row.assert_called_once()
        expired, = alice.get_received()
        self.assertEqual(expired['name'], 'simulation_status')
        self.assertEqual(expired['args'], [{'status': 'expired'}])
        self.assertEqual(bob.get_received(), [])
        self.assertIsNone(dashboard.map_uuid_to_simulation('alice'))

    def test_concurrent_initialization_reuses_one_simulation_and_expires_it(self):
        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(dashboard.initialize_simulation, ['alice'] * 4))
        self.assertTrue(all(result is results[0] for result in results))
        self.resources.assert_called_once()
        auth.remove_session('alice')
        self.connect('bob')
        self.assertIsNone(dashboard.map_uuid_to_simulation('alice'))

    def test_inference_failure_does_not_count_as_flagged_traffic(self):
        alice = self.connect('alice')
        alice.get_received()
        simulator = dashboard.initialize_simulation('alice')['data_simulator']
        stop = threading.Event()

        def fail_prediction(_features):
            stop.set()
            raise RuntimeError('model failure')

        simulator.model.side_effect = fail_prediction
        simulator.get_random_row = Mock(return_value=(Mock(values=np.array([0, 1])), None))
        simulator.prepare_update_data = Mock(return_value={})
        with self.assertLogs(dashboard.logger, level='ERROR'):
            simulator.simulate_incoming_data(stop)
        simulator.model.assert_called_once()
        event, = alice.get_received()
        self.assertEqual(event['args'][0]['status'], 'error')
        self.assertEqual((simulator.normal_count, simulator.bad_count), (0, 0))
        self.assertFalse(simulator.last_120_rows)

    def test_reset_waits_for_in_flight_work_before_clearing_history(self):
        alice = self.connect('alice')
        simulation = dashboard.initialize_simulation('alice')
        simulator = simulation['data_simulator']

        def finish_pending_update(stop):
            stop.wait(5)
            simulator.normal_count += 1
            simulator.last_120_rows.append('pending')

        simulator.simulate_incoming_data = finish_pending_update
        self.addCleanup(dashboard.stop_user_simulation, simulation)
        alice.emit('start_simulation')
        alice.get_received()
        alice.emit('reset_data')
        self.assertEqual(alice.get_received()[0]['args'], [{'status': 'reset'}])
        self.assertIsNone(simulation['thread'])
        self.assertEqual(simulator.normal_count, 0)
        self.assertFalse(simulator.last_120_rows)


class SharedSamplingTests(unittest.TestCase):
    def test_positions_are_shared_and_both_row_views_use_the_same_index(self):
        standardized, display, labels = MagicMock(), MagicMock(), MagicMock()
        labels.transform.return_value = [1]
        standardized['label'].to_numpy.return_value = np.array([0, 1])
        standardized.iloc.__getitem__.side_effect = ['attack', 'normal']
        display.iloc.__getitem__.side_effect = ['attack view', 'normal view']

        with (
            patch.object(dashboard, 'simulation_resources', None),
            patch.object(dashboard, 'load_model_for_dataset'),
            patch.object(dashboard, 'load_dataset', return_value=(
                standardized, display, labels, {}, None,
            )) as load,
            patch.object(dashboard.np.random, 'rand', side_effect=[0, 0.99]),
        ):
            first = dashboard.DataSimulator(*dashboard.load_simulation_resources())
            second = dashboard.DataSimulator(*dashboard.load_simulation_resources())
            load.assert_called_once()
            self.assertIs(first.normal_positions, second.normal_positions)
            self.assertIs(first.attack_positions, second.attack_positions)
            self.assertEqual(first.get_random_row(), ('attack', 'attack view'))
            self.assertEqual(second.get_random_row(), ('normal', 'normal view'))
            self.assertEqual(standardized.iloc.__getitem__.call_args_list,
                             display.iloc.__getitem__.call_args_list)
            self.assertEqual([call.args[0] for call in display.iloc.__getitem__.call_args_list], [0, 1])
