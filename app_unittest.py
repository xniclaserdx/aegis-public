import hashlib
import os
import atexit
from socket import SocketIO
import tempfile
from pathlib import Path
import threading
import time
import unittest
from unittest.mock import MagicMock, mock_open, patch

from flask import Flask
from flask_socketio import SocketIO, SocketIOTestClient
os.environ.setdefault('SECRET_KEY', 'test-secret')
os.environ.setdefault('PASSWORD_PEPPER', 'test-pepper')
os.environ.setdefault('FORCE_HTTPS', 'False')
os.environ.setdefault('WTF_CSRF_ENABLED', 'False')

import app_start_login_register as auth_module

TEST_RUNTIME_DIR = tempfile.TemporaryDirectory()
atexit.register(TEST_RUNTIME_DIR.cleanup)
auth_module.CSV_FILE = os.path.join(TEST_RUNTIME_DIR.name, "users_datastore.csv")
auth_module.TXT_FILE = os.path.join(TEST_RUNTIME_DIR.name, "log.txt")

from app_start_login_register import (
    is_valid_email,
    session_garbage_collector_thread,
    extend_session,
    log_event,
    store_session,
    get_session,
    remove_session,
    get_session_role,
    get_session_email,
    send_email,
    send_verification_code,
    send_reset_password_email,
    is_password_strong,
    create_user_dict,
    register_user,
    get_users_from_csv,
    authenticate_user
)
import pandas as pd
import torch
from sklearn.preprocessing import LabelEncoder, StandardScaler
from torch.utils.data import DataLoader

from app_dashboard import (DataSimulator, SimpleNN, calculate_sha256, simulation_room,
                           map_uuid_to_simulation, initialize_simulation,
                           decode_categorical_columns, reorder_columns,
                           get_user_info, start_user_simulation, stop_user_simulation,
                           reset_user_data)
from app_start_login_register import (app, create_user_dict, get_session,
                                      is_password_strong, is_valid_email,
                                      remove_session, store_session, get_user_attribute,
                                      validate_email, validate_password,
                                      validate_login_email,
                                      initiate_verification, generate_coupon_cookie,
                                      generate_session_token, generate_verification_code,
                                      store_verification_coupon, get_verification_coupon,
                                      is_correct_code, login_user, generate_reset_token,
                                      validate_reset_email, user_exists, process_reset_request,
                                      find_reset_token, hash_password, update_user_password,
                                      remove_reset_token)
from backend_train import NetDataset, evaluate, train

class TestDashboardFunctionsNoRoutes(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch('app_dashboard.simulations', []))

    @patch('app_dashboard.load_simulation_resources')
    @patch('threading.Thread')
    def test_initialize_simulation(self, mock_thread, mock_load_resources):
        user_uuid = 'test-uuid'
        mock_data_simulator = MagicMock()
        mock_load_resources.return_value = tuple(MagicMock() for _ in range(6))
        with patch('app_dashboard.DataSimulator', return_value=mock_data_simulator):
            result = initialize_simulation(user_uuid)

        self.assertEqual(result['data_simulator'].uuid, user_uuid)
        mock_thread.assert_not_called()
        self.assertIsNone(result['thread'])
    

    def test_map_uuid_to_simulation(self):
        """Test the map_uuid_to_simulation function."""
        with patch('app_dashboard.simulations', [
            ("uuid-123", {"name": "Simulation A", "status": "running"}),
            ("uuid-456", {"name": "Simulation B", "status": "stopped"}),
            ("uuid-789", {"name": "Simulation C", "status": "paused"}),
        ]):
            # Test valid UUID
            result = map_uuid_to_simulation("uuid-123")
            self.assertEqual(result, {"name": "Simulation A", "status": "running"})
            # Test invalid UUID
            result = map_uuid_to_simulation("uuid-999")
            self.assertIsNone(result)
            # Test empty UUID
            result = map_uuid_to_simulation("")
            self.assertIsNone(result)
            # Test None as UUID
            result = map_uuid_to_simulation(None)
            self.assertIsNone(result)


    def test_decode_categorical_columns(self):
        import pandas as pd
        df = pd.DataFrame({'category': [0, 1, 2]})
        le_encoders = {'category': MagicMock(classes_=['a', 'b', 'c'])}

        result = decode_categorical_columns(df, le_encoders)
        self.assertListEqual(result['category'].tolist(), ['a', 'b', 'c'])

    def test_reorder_columns(self):
        import pandas as pd
        df = pd.DataFrame({'timestamp': [1, 2], 'data': [3, 4]})

        result = reorder_columns(df)
        self.assertListEqual(result.columns.tolist(), ['timestamp', 'data'])

    @patch('builtins.open', new_callable=mock_open, read_data=b'test content')
    def test_calculate_sha256_opens_binary(self, mock_file):
        file_path = '/mock/path/file.txt'
        expected_hash = hashlib.sha256(b'test content').hexdigest()

        result = calculate_sha256(file_path)
        self.assertEqual(result, expected_hash)
        mock_file.assert_called_once_with(file_path, 'rb')

    def test_get_user_info(self):
        with patch('app_dashboard.get_session_email', return_value='test@example.com') as mock_email, \
             patch('app_dashboard.get_session_role', return_value='admin') as mock_role:
            result = get_user_info('mock-session-data')

        self.assertEqual(result, {'email': 'test@example.com', 'role': 'admin'})
        mock_email.assert_called_once_with('mock-session-data')
        mock_role.assert_called_once_with('mock-session-data')

    @patch('app_dashboard.socketio.emit')
    def test_start_stop_and_restart(self, mock_emit):
        simulator = MagicMock(uuid='test-session')
        simulator.simulate_incoming_data.side_effect = lambda stop: stop.wait(5)
        simulation = {
            'status': threading.Event(),
            'data_simulator': simulator,
            'control_lock': threading.Lock(),
            'thread': None,
        }
        self.addCleanup(stop_user_simulation, simulation)
        stop_user_simulation(simulation)
        for _ in range(2):
            start_user_simulation(simulation)
            worker = simulation['thread']
            self.assertTrue(worker.is_alive())
            start_user_simulation(simulation)
            self.assertIs(simulation['thread'], worker)
            stop_user_simulation(simulation)
            stop_user_simulation(simulation)
            self.assertFalse(worker.is_alive())
            self.assertIsNone(simulation['thread'])
        self.assertEqual(simulator.simulate_incoming_data.call_count, 2)
        self.assertEqual(mock_emit.call_args_list, [
            unittest.mock.call('simulation_status', {'status': 'started'}, to=simulation_room('test-session')),
            unittest.mock.call('simulation_status', {'status': 'stopped'}, to=simulation_room('test-session')),
        ] * 2)

    @patch('app_dashboard.socketio.emit')
    def test_reset_user_data(self, mock_emit):
        simulation = {
            'data_simulator': MagicMock(uuid='test-session', normal_count=5, bad_count=3, last_120_rows=[1, 2, 3]),
            'control_lock': threading.Lock(),
            'thread': None,
            'status': threading.Event(),
        }

        reset_user_data(simulation)

        self.assertEqual(simulation['data_simulator'].normal_count, 0)
        self.assertEqual(simulation['data_simulator'].bad_count, 0)
        self.assertListEqual(simulation['data_simulator'].last_120_rows, [])
        mock_emit.assert_called_once_with('simulation_status', {'status': 'reset'}, to=simulation_room('test-session'))

    def test_calculate_sha256(self):
        test_content = b'Test content for SHA256'
        test_file = 'test_file.tmp'
        with open(test_file, 'wb') as f:
            f.write(test_content)
        expected_hash = hashlib.sha256(test_content).hexdigest()
        actual_hash = calculate_sha256(test_file)
        self.assertEqual(actual_hash, expected_hash)
        os.remove(test_file)

class TestLoginRegisterFunctionsNoRoutes(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = directory / 'users.csv'
        self.enterContext(patch.multiple(
            auth_module, CSV_FILE=self.path, TXT_FILE=directory / 'audit.txt',
            session_store={}, coupon_store=[], reset_password_tokens=[],
        ))

    def test_is_valid_email(self):
        self.assertTrue(is_valid_email('test@example.com'))
        self.assertFalse(is_valid_email('invalid-email'))

    @patch('app_start_login_register.session_store', new_callable=dict)
    def test_store_session(self, mock_session_store):
        store_session('session_token', 'test@example.com', 'user', time.time() + 1800)
        self.assertIn('session_token', mock_session_store)
        self.assertEqual(mock_session_store['session_token']['email'], 'test@example.com')

    @patch('app_start_login_register.session_store', new_callable=dict)
    def test_get_session(self, mock_session_store):
        mock_session_store['session_token'] = {'email': 'test@example.com', 'expiry': time.time() + 1800}
        session = get_session('session_token')
        self.assertEqual(session['email'], 'test@example.com')

    @patch('app_start_login_register.session_store', new_callable=dict)
    def test_remove_session(self, mock_session_store):
        mock_session_store['session_token'] = {'email': 'test@example.com', 'expiry': time.time() + 1800}
        remove_session('session_token')
        self.assertNotIn('session_token', mock_session_store)

    @patch('app_start_login_register.session_store', new_callable=dict)
    def test_get_session_role(self, mock_session_store):
        mock_session_store['session_token'] = {'role': 'user', 'expiry': time.time() + 1800}
        role = get_session_role('session_token')
        self.assertEqual(role, 'user')

    @patch('app_start_login_register.session_store', new_callable=dict)
    def test_get_session_email(self, mock_session_store):
        mock_session_store['session_token'] = {'email': 'test@example.com', 'expiry': time.time() + 1800}
        email = get_session_email('session_token')
        self.assertEqual(email, 'test@example.com')

    @patch('app_start_login_register.send_email')
    def test_send_verification_code(self, mock_send_email):
        send_verification_code('test@example.com', '123456')
        mock_send_email.assert_called_with('test@example.com', '2-Factor Authentication Code', unittest.mock.ANY, is_html=True)

    @patch('app_start_login_register.open', new_callable=unittest.mock.mock_open)
    def test_log_event(self, mock_open):
        log_event('Test event')
        mock_open.assert_called_with(auth_module.TXT_FILE, "a", newline="")
        mock_open().write.assert_called_with(unittest.mock.ANY)

    def test_get_user_attribute(self):
        user_data = {'email': 'test@example.com', 'role': 'user'}
        self.assertEqual(get_user_attribute(user_data, 'email'), 'test@example.com')
        self.assertIsNone(get_user_attribute(user_data, 'invalid'))

    def test_is_password_strong(self):
        self.assertTrue(is_password_strong('StrongPass1!')[0])
        self.assertFalse(is_password_strong('weak')[0])

    def test_create_user_dict(self):
        user_data = ['test@example.com', 'hashed_password', 'user', '0']
        user_dict = create_user_dict(user_data)
        self.assertEqual(user_dict['email'], 'test@example.com')

    def test_validate_email(self):
        self.assertTrue(validate_email('test@example.com'))
        self.assertFalse(validate_email('invalid-email'))

    def test_validate_password(self):
        self.assertTrue(validate_password('StrongPass1!'))
        self.assertFalse(validate_password('weak'))

    def test_register_user(self):
        self.assertTrue(register_user('test@example.com', 'StrongPass1!'))
        self.assertFalse(register_user('test@example.com', 'StrongPass2!'))
        users = get_users_from_csv()
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]['role'], 'user')
        self.assertIsNotNone(authenticate_user(users, 'test@example.com', 'StrongPass1!'))


    def test_validate_login_email(self):
        self.assertTrue(validate_login_email('test@example.com'))
        self.assertFalse(validate_login_email('invalid-email'))

    def test_get_users_from_csv(self):
        self.path.write_text('test@example.com,hashed_password,user,0\n')
        users = get_users_from_csv()
        self.assertEqual(users[0]['email'], 'test@example.com')

    def test_authenticate_user(self):
        users = [{'email': 'test@example.com', 'hashed_password': hash_password('StrongPass1!', 'test@example.com')}]
        user = authenticate_user(users, 'test@example.com', 'StrongPass1!')
        self.assertEqual(user['email'], 'test@example.com')

    @patch('app_start_login_register.send_verification_code')
    @patch('app_start_login_register.prepare_verification_response')
    def test_initiate_verification(self, mock_prepare_response, mock_send_verification_code):
        user = {'email': 'test@example.com', 'hashed_password': 'hashed_password'}
        form = MagicMock()
        response = MagicMock()
        mock_prepare_response.return_value = response
        result = initiate_verification(user, form)
        self.assertEqual(result, response)
        mock_send_verification_code.assert_called()

    def test_generate_coupon_cookie(self):
        response = MagicMock()
        result = generate_coupon_cookie(response)
        self.assertTrue(isinstance(result, str))
        response.set_cookie.assert_called_with('coupon', result, secure=True, httponly=True, samesite='Lax', expires=unittest.mock.ANY)

    def test_generate_session_token(self):
        token = generate_session_token()
        self.assertTrue(isinstance(token, str))

    def test_generate_verification_code(self):
        code = generate_verification_code()
        self.assertTrue(code.isdigit())
        self.assertEqual(len(code), 6)

    @patch('app_start_login_register.coupon_store', new_callable=list)
    def test_store_verification_coupon(self, mock_coupon_store):
        user = {'email': 'test@example.com', 'hashed_password': 'hashed_password', 'role': 'user'}
        store_verification_coupon(user, 'coupon_cookie_value', 'session_token', '123456')
        self.assertEqual(mock_coupon_store[0]['email'], 'test@example.com')
        coupon = get_verification_coupon('coupon_cookie_value')
        self.assertTrue(is_correct_code('123456', coupon['verify_code']))
        self.assertIsNone(get_verification_coupon('coupon_cookie_value'))

    def test_is_correct_code(self):
        correct_code = hashlib.sha256('123456'.encode()).hexdigest()
        self.assertTrue(is_correct_code('123456', correct_code))
        self.assertFalse(is_correct_code('654321', correct_code))

    @patch('app_start_login_register.store_session')
    def test_login_user(self, mock_store_session):
        response = MagicMock()
        verification_coupon = {'email': 'test@example.com', 'session_token': 'session_token', 'role': 'user'}
        result = login_user(response, verification_coupon)
        mock_store_session.assert_called_with('session_token', 'test@example.com', 'user', unittest.mock.ANY)
        response.set_cookie.assert_called_with('logged_in', 'session_token', secure=True, httponly=True, samesite='Lax', expires=unittest.mock.ANY)
        self.assertEqual(result, response)

    def test_generate_reset_token(self):
        token = generate_reset_token('test@example.com')
        self.assertTrue(isinstance(token['token'], str))

    def test_validate_reset_email(self):
        self.assertTrue(validate_reset_email('test@example.com'))
        self.assertFalse(validate_reset_email('invalid-email'))

    def test_user_exists(self):
        users = [{'email': 'test@example.com'}]
        self.assertTrue(user_exists(users, 'test@example.com'))
        self.assertFalse(user_exists(users, 'new@example.com'))

    @patch('app_start_login_register.send_reset_password_email')
    def test_process_reset_request(self, mock_send_reset_password_email):
        self.path.write_text('test@example.com,hashed_password,user,0\n')
        result = process_reset_request('test@example.com')
        self.assertEqual(result, "If an account exists for this address, check your email for reset instructions.")
        mock_send_reset_password_email.assert_called()

    @patch('app_start_login_register.reset_password_tokens', new_callable=list)
    def test_find_reset_token(self, mock_reset_password_tokens):
        mock_reset_password_tokens.append({'token': 'reset_token', 'email': 'test@example.com', 'expiry': time.time() + 300})
        token = find_reset_token('reset_token')
        self.assertEqual(token['email'], 'test@example.com')

    def test_hash_password(self):
        hashed_password = hash_password('StrongPass1!', 'test@example.com')
        self.assertTrue(isinstance(hashed_password, str))

    def test_update_user_password(self):
        self.path.write_text('test@example.com,hashed_password,user,0\n')
        self.assertTrue(update_user_password('test@example.com', 'new_hashed_password'))
        self.assertEqual(self.path.read_text(), 'test@example.com,new_hashed_password,user,0\n')

    @patch('app_start_login_register.reset_password_tokens', new_callable=list)
    def test_remove_reset_token(self, mock_reset_password_tokens):
        mock_reset_password_tokens.append({'token': 'reset_token', 'email': 'test@example.com'})
        remove_reset_token({'token': 'reset_token', 'email': 'test@example.com'})
        self.assertNotIn({'token': 'reset_token', 'email': 'test@example.com'}, mock_reset_password_tokens)

"""
We test only these routes as we want to check POST and GET requests, we also want to check the responses
We want to make sure that if we send a POST request, we get the correct response back
This is logic that is not tested in the functions above
"""
class TestLoginRegisterRoutes(unittest.TestCase):
    def setUp(self):
        self.app = app
        self.client = self.app.test_client()
        self.app.config['TESTING'] = True
        self.app.config['WTF_CSRF_ENABLED'] = False
        auth_module.RATE_LIMIT.clear()
        auth_module.banned_ip_for_run.clear()
        auth_module.session_store.clear()
        auth_module.coupon_store.clear()
        auth_module.reset_password_tokens.clear()
        open(auth_module.CSV_FILE, 'w').close()
        open(auth_module.TXT_FILE, 'w').close()

    def test_store_cookie(self):
        with self.client as c:
            with c.session_transaction() as sess:
                sess['logged_in'] = 'admin_session_token'
                store_session('admin_session_token', 'admin@example.com', 'admin', time.time() + 1800)
                c.set_cookie('logged_in', 'admin_cookie')

    def test_index_redirect(self):
        response = self.client.get('/', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Login', response.data)

    def test_register_get(self):
        response = self.client.get('/register', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Register', response.data)

    def test_register_post(self):
        response = self.client.post('/register', data={
            'email': 'test@example.com',
            'password': 'Password123!',
            'role': 'user'
        }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Registration successful', response.data)

    def test_login_get(self):
        response = self.client.get('/login', follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Login', response.data)

    def test_login_post(self):
        with open(auth_module.CSV_FILE, 'w', newline='') as users_file:
            users_file.write(f"test@example.com,{hash_password('Password123!', 'test@example.com')},user,0\n")
        with patch('app_start_login_register.send_verification_code'):
            response = self.client.post('/login', data={
                'email': 'test@example.com',
                'password': 'Password123!'
            }, follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Verify Code', response.data)

# Note: Additional route tests are not included as they are tested indirectly by the functions
# that are called by the routes. For comprehensive testing, End-to-End and Integration testing
# with tools like Selenium would be needed. The current unit tests provide adequate coverage
# for the core functionality.

# Note: Training tests are not included in the standard test suite to avoid
# long-running model training in CI/CD pipelines. If you need to test the training
# functionality, uncomment the TestBackendTrain class below.

# We don't want to keep training a model in every git pipeline run
# If you want to test the training, uncomment the following code
class TestBackendTrain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.df = pd.DataFrame({
            'duration': [0.0, 1.0, 2.0, 3.0],
            'src_bytes': [10.0, 20.0, 30.0, 40.0],
            'dst_bytes': [5.0, 15.0, 25.0, 35.0],
            'count': [1.0, 2.0, 3.0, 4.0],
            'label': ['normal.', 'attack.', 'normal.', 'attack.']
        })
        cls.label_enc = LabelEncoder()
        cls.df['label'] = cls.label_enc.fit_transform(cls.df['label'])
        scaler = StandardScaler()
        cls.df[cls.df.columns[:-1]] = scaler.fit_transform(cls.df[cls.df.columns[:-1]])

    def test_dataset(self):
        dataset = NetDataset(self.df)
        self.assertEqual(len(dataset), len(self.df))
        features, labels = dataset[0]
        self.assertEqual(features.shape[0], self.df.shape[1] - 1)
        self.assertIsInstance(features, torch.Tensor)
        self.assertIsInstance(labels, torch.Tensor)

    def test_model_initialization(self):
        input_size = self.df.shape[1] - 1
        hidden_size = 128
        output_size = len(self.label_enc.classes_)
        model = SimpleNN(input_size, hidden_size, output_size)
        self.assertEqual(model.fc1.in_features, input_size)
        self.assertEqual(model.fc1.out_features, hidden_size)
        self.assertEqual(model.fc3.out_features, output_size)
    def test_training(self):
        input_size = self.df.shape[1] - 1
        hidden_size = 128
        output_size = len(self.label_enc.classes_)
        device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        model = SimpleNN(input_size, hidden_size, output_size).to(device)
        opt = torch.optim.Adam(model.parameters(), lr=0.001)
        loss_fn = torch.nn.CrossEntropyLoss()
        dataset = NetDataset(self.df)
        dataloader = DataLoader(dataset, batch_size=32, shuffle=True)
        train(model, dataloader, loss_fn, opt, epochs=1, device=device)
        self.assertTrue(model.fc1.weight.grad is not None)

    def test_evaluation(self):
        input_size = self.df.shape[1] - 1
        hidden_size = 128
        output_size = len(self.label_enc.classes_)
        device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        model = SimpleNN(input_size, hidden_size, output_size).to(device)
        dataset = NetDataset(self.df)
        dataloader = DataLoader(dataset, batch_size=32, shuffle=False)
        evaluate(model, dataloader, device)
        # No assertion here, just ensuring the function runs without errors

if __name__ == "__main__":
    unittest.main()
