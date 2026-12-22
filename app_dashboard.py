import hashlib
import logging
import os
import threading
from collections import deque
from datetime import datetime

import numpy as np
import pandas as pd
import torch
from flask import Blueprint, Flask, jsonify, render_template, request, send_file
from flask_socketio import SocketIO, disconnect, join_room

from traffic_data import load_dataset
from traffic_model import HIDDEN_LAYER_SIZE, SimpleNN
from app_start_login_register import get_session_email, get_session_role, role_required

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

dashboard_routes = Blueprint("dashboard_routes",__name__)
socketio = SocketIO()


def simulation_room(session_id: str) -> str:
    """Keep the session cookie out of Socket.IO room names and payloads."""
    return 'simulation:' + hashlib.sha256(session_id.encode()).hexdigest()


def dashboard_session() -> str | None:
    session_id = request.cookies.get('logged_in')
    if session_id and get_session_role(session_id) in ('user', 'admin'):
        return session_id
    return None


# Configuration constants
LAST_ROWS_BUFFER_SIZE = 120  # Number of recent rows to keep in memory for data table display
ATTACK_SAMPLING_PROBABILITY = 0.08  # Probability of sampling attack traffic (8%)

model_file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trained_nn_model.pth")


class DataSimulator:
    """Keep counters and history per session while sharing read-only traffic resources."""

    def __init__(self, model, df, df_copy, label_enc, le_encoders, sample_positions):
        self.model = model # Neural network model
        self.df = df # Original dataset standardized for model input
        self.df_copy = df_copy # Copy of the original dataset for display purposes
        self.label_enc = label_enc # Label encoder for the target column
        self.le_encoders = le_encoders # Label encoders for the categorical columns
        self.normal_positions, self.attack_positions = sample_positions
        self.last_120_rows = deque(maxlen=LAST_ROWS_BUFFER_SIZE)  # Using deque for FIFO efficiency
        self.normal_count = 0 # Counter for normal traffic
        self.bad_count = 0 # Counter for bad traffic (attacks)
        self.label_mapping = {i: label for i, label in enumerate(label_enc.classes_)}  # Initialize once
        self.uuid = None  # Server-side session identifier assigned by initialize_simulation.

    def session_active(self):
        if get_session_role(self.uuid) in ('user', 'admin'):
            return True
        socketio.emit('simulation_status', {'status': 'expired'}, to=simulation_room(self.uuid))
        prune_simulations()
        return False

    def simulate_incoming_data(self, stop_event: threading.Event) -> None:
        while not stop_event.is_set():
            try:
                if not self.session_active():
                    return
                current_time = datetime.now().strftime('%H:%M:%S')
                row, original_row = self.get_random_row()
                update_data = self.prepare_update_data(current_time, original_row)
                predicted_label_str = self.predict_label(row)
                if not self.session_active():
                    return
                self.update_counters(predicted_label_str)
                bad_traffic_percentage = self.calculate_bad_traffic_percentage()
                self.update_data(update_data, predicted_label_str, bad_traffic_percentage)
                socketio.emit('update_data', update_data, to=simulation_room(self.uuid))
                self.update_last_120_rows(current_time, original_row, predicted_label_str)
                stop_event.wait(1)
            except Exception:
                logger.exception("Dashboard simulation stopped unexpectedly")
                socketio.emit('simulation_status', {
                    'status': 'error', 'message': 'Simulation interrupted. Try starting it again.'
                }, to=simulation_room(self.uuid))
                return

    def get_random_row(self):
        """Pick one position, keeping standardized and display rows aligned."""
        attack = np.random.rand() < ATTACK_SAMPLING_PROBABILITY
        positions = self.attack_positions if attack else self.normal_positions
        position = int(np.random.choice(positions))
        return self.df.iloc[position], self.df_copy.iloc[position]

    def update_counters(self, predicted_label_str):
        if predicted_label_str == 'normal.':
            self.normal_count += 1
        else:
            self.bad_count += 1

    def calculate_bad_traffic_percentage(self):
        total_count = self.normal_count + self.bad_count
        return (self.bad_count / total_count) * 100 if total_count > 0 else 0

    def update_data(self, update_data, predicted_label_str, bad_traffic_percentage):
        update_data.update({
            'predicted_label': predicted_label_str,
            'normal_count': self.normal_count,
            'bad_count': self.bad_count,
            'bad_traffic_percentage': bad_traffic_percentage,
        })

    def predict_label(self, row: pd.Series) -> str:
        """Only a successful model prediction should contribute to traffic counts."""
        features = torch.tensor(row.values[:-1], dtype=torch.float32).unsqueeze(0)
        with torch.inference_mode():
            predicted_index = self.model(features).argmax(dim=1).item()
        return self.label_mapping[predicted_index]

    def update_last_120_rows(self, current_time: str, original_row: pd.Series, predicted_label_str: str) -> None:
        try:
            new_row = original_row.copy() # Copy the original row for display purposes
            new_row['timestamp'] = current_time # Update the timestamp in the new row
            new_row['predicted_label'] = predicted_label_str # Update the predicted label in the new row
            new_row['label'] = self.label_enc.inverse_transform([int(original_row['label'])])[0] # Update the real label in the new row
            self.last_120_rows.append(new_row) # Append the new row to the last 120 rows
        except Exception as e:
            logger.error(f"Error updating last 120 rows: {str(e)}")
            return None

    def prepare_update_data(self, current_time: str, original_row: pd.Series) -> dict:
        """Build the public traffic fields sent to a session's dashboard."""
        return {
            'timestamp': current_time, 
            'duration': int(original_row['duration']),
            'protocol_type': self.le_encoders['protocol_type'].inverse_transform([int(original_row['protocol_type'])])[0],
            'service': self.le_encoders['service'].inverse_transform([int(original_row['service'])])[0],
            'flag': self.le_encoders['flag'].inverse_transform([int(original_row['flag'])])[0],
            'src_bytes': int(original_row['src_bytes']),
            'dst_bytes': int(original_row['dst_bytes']),
            'logged_in': int(original_row['logged_in']),
            'count': int(original_row['count']),
            'srv_count': int(original_row['srv_count']),
            'same_srv_rate': float(original_row['same_srv_rate']),
            'diff_srv_rate': float(original_row['diff_srv_rate']),
            'srv_diff_host_rate': float(original_row['srv_diff_host_rate']),
            'dst_host_count': int(original_row['dst_host_count']),
            'dst_host_srv_count': int(original_row['dst_host_srv_count']),
            'predicted_label': None,
            'real_label': self.label_enc.inverse_transform([int(original_row['label'])])[0],
            'normal_count': self.normal_count,
            'bad_count': self.bad_count,
            'bad_traffic_percentage': 0,
        }

simulation_resources = None


def load_model_for_dataset(loaded_df, loaded_label_enc, model_path: str = model_file_path):
    """Load the pre-trained model for the already prepared dataset."""
    try:
        loaded_model = SimpleNN(
            input_size=loaded_df.shape[1] - 1,
            hidden_size=HIDDEN_LAYER_SIZE,
            output_size=len(loaded_label_enc.classes_)
        )
        checkpoint = torch.load(model_path, map_location='cpu', weights_only=True)
        loaded_model.load_state_dict(checkpoint['model_state_dict'])
        loaded_model.eval()
        return loaded_model
    except Exception as e:
        raise RuntimeError("Unable to load trained_nn_model.pth.") from e

def load_simulation_resources():
    """Load dashboard data and model once, on demand."""
    global simulation_resources
    if simulation_resources is None:
        loaded_df, loaded_df_copy, loaded_label_enc, loaded_le_encoders, _ = load_dataset()
        loaded_model = load_model_for_dataset(loaded_df, loaded_label_enc)
        # Build compact indices once, avoiding two full filtered frames for every user.
        normal_code = loaded_label_enc.transform(['normal.'])[0]
        normal = loaded_df['label'].to_numpy() == normal_code
        positions = np.flatnonzero(normal), np.flatnonzero(~normal)
        if not all(len(group) for group in positions):
            raise RuntimeError("The simulation requires both normal and attack traffic.")
        simulation_resources = (
            loaded_model,
            loaded_df,
            loaded_df_copy,
            loaded_label_enc,
            loaded_le_encoders,
            positions,
        )
    return simulation_resources

# Keep one worker per authenticated session across refreshes and multiple tabs.
simulations = []
_pending_starts = {}
_registry_lock = threading.RLock()
_initialization_lock = threading.Lock()


def map_uuid_to_simulation(uuid: str) -> dict | None:
    with _registry_lock:
        return next((sim for token, sim in simulations if token == uuid), None)


def prune_simulations():
    """Release inactive histories after a session expires or is revoked."""
    with _registry_lock:
        simulations[:] = [(token, sim) for token, sim in simulations
                          if get_session_role(token) in ('user', 'admin')]


def initialize_simulation(user_uuid: str, ticket=None) -> dict | None:
    """Serialize cold starts without blocking reads of the existing registry."""
    with _initialization_lock:
        simulation = map_uuid_to_simulation(user_uuid)
        if simulation is None:
            simulator = DataSimulator(*load_simulation_resources())
            simulator.uuid = user_uuid
            simulation = {
                'status': threading.Event(),
                'data_simulator': simulator,
                'thread': None,
                'control_lock': threading.Lock(),
            }
            with _registry_lock:
                # Stop or Reset can invalidate this start while the shared model loads.
                if ticket is not None and _pending_starts.get(user_uuid) is not ticket:
                    return None
                simulations.append((user_uuid, simulation))
        return simulation


def decode_categorical_columns(df, le_encoders):
    for col, encoder in le_encoders.items():
        if col in df.columns:
            label_mapping = {i: label for i, label in enumerate(encoder.classes_)}
            df[col] = df[col].map(label_mapping)
    return df

def reorder_columns(df):
    cols = list(df.columns)
    if 'timestamp' in cols:
        cols.insert(0, cols.pop(cols.index('timestamp')))
    return df[cols]


def calculate_sha256(file_path) -> str | None:
    """Return a digest only when the entire checkpoint is readable."""
    digest = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for block in iter(lambda: f.read(65536), b""):
                digest.update(block)
    except OSError:
        logger.warning("Model checksum unavailable", exc_info=True)
        return None
    return digest.hexdigest()

def get_user_info(user_data_from_session: str) -> dict:
    """Retrieve user information from session data."""
    return {
        'email': get_session_email(user_data_from_session),
        'role': get_session_role(user_data_from_session)
    }

def start_user_simulation(simulation: dict) -> bool:
    if not simulation:
        return False
    with simulation['control_lock']:
        worker = simulation['thread']
        if worker is not None and worker.is_alive():
            return False
        simulator = simulation['data_simulator']
        simulation['status'].clear()
        worker = threading.Thread(
            target=simulator.simulate_incoming_data,
            args=(simulation['status'],),
            daemon=True,
        )
        simulation['thread'] = worker
        # The first update (or a worker error) must follow the started event.
        socketio.emit('simulation_status', {'status': 'started'}, to=simulation_room(simulator.uuid))
        worker.start()
        return True


def _stop_worker(simulation: dict) -> bool:
    """Called under the control lock so reset cannot race with a new start."""
    worker = simulation['thread']
    if worker is None or not worker.is_alive():
        return False
    simulation['status'].set()
    worker.join()
    simulation['thread'] = None
    return True


def stop_user_simulation(simulation: dict) -> bool:
    if not simulation:
        return False
    with simulation['control_lock']:
        if not _stop_worker(simulation):
            return False
        socketio.emit('simulation_status', {'status': 'stopped'},
                      to=simulation_room(simulation['data_simulator'].uuid))
        return True


def reset_user_data(simulation: dict) -> None:
    if not simulation:
        return
    with simulation['control_lock']:
        _stop_worker(simulation)
        simulator = simulation['data_simulator']
        simulator.normal_count = 0
        simulator.bad_count = 0
        simulator.last_120_rows.clear()
        socketio.emit('simulation_status', {'status': 'reset'}, to=simulation_room(simulator.uuid))


@dashboard_routes.route('/user_info')
@role_required('user','admin')
def user_info() -> jsonify:
    """Return user information as JSON."""
    try:
        user_data_from_session = request.cookies.get("logged_in")
        user_data = get_user_info(user_data_from_session)
        return jsonify(user_data)
    except Exception as e:
        logger.error(f"Error during user information retrieval: {str(e)}")
        return "Error during user information retrieval. Please check the user information logic."

def send_current_status(simulation):
    """Sync a new tab or acknowledge a command already applied by another tab."""
    if simulation is None:
        socketio.emit('simulation_status', {'status': 'stopped'}, to=request.sid)
        return
    with simulation['control_lock']:
        worker = simulation['thread']
        simulator = simulation['data_simulator']
        socketio.emit('simulation_status', {
            'status': 'started' if worker and worker.is_alive() else 'stopped',
            'normal_count': simulator.normal_count,
            'bad_count': simulator.bad_count,
        }, to=request.sid)


@socketio.on('connect')
def connect_dashboard(auth=None):
    """Authorize the handshake and synchronize just the connecting tab."""
    session_id = dashboard_session()
    if not session_id:
        return False
    prune_simulations()
    join_room(simulation_room(session_id))
    with _registry_lock:
        if session_id in _pending_starts:
            socketio.emit('simulation_status', {'status': 'starting'}, to=request.sid)
            return
        simulation = map_uuid_to_simulation(session_id)
    send_current_status(simulation)


@socketio.on('start_simulation')
def start_simulation() -> None:
    session_id = dashboard_session()
    if not session_id:
        return disconnect()
    room = simulation_room(session_id)
    with _registry_lock:
        if session_id in _pending_starts:
            socketio.emit('simulation_status', {'status': 'starting'}, to=request.sid)
            return
        simulation = map_uuid_to_simulation(session_id)
        if simulation is None:
            ticket = _pending_starts[session_id] = object()
            socketio.emit('simulation_status', {'status': 'starting'}, to=room)
    if simulation is not None:
        if not start_user_simulation(simulation):
            send_current_status(simulation)
        return
    try:
        simulation = initialize_simulation(session_id, ticket)
    except Exception:
        logger.exception("Failed to start simulation")
        simulation = None
    with _registry_lock:
        # A newer request may already own the session after cancellation.
        if _pending_starts.get(session_id) is not ticket:
            return
        del _pending_starts[session_id]
        if not dashboard_session():
            socketio.emit('simulation_status', {'status': 'expired'}, to=room)
            prune_simulations()
            return disconnect()
        if simulation is None:
            socketio.emit('simulation_status', {
                'status': 'error',
                'message': 'Simulation unavailable. Check the server model and traffic data.',
            }, to=room)
            return
        start_user_simulation(simulation)


def cancel_pending_start(session_id, status):
    with _registry_lock:
        if _pending_starts.pop(session_id, None) is None:
            return False
        socketio.emit('simulation_status', {'status': status}, to=simulation_room(session_id))
        return True


@socketio.on('stop_simulation')
def stop_simulation() -> None:
    session_id = dashboard_session()
    if not session_id:
        return disconnect()
    if cancel_pending_start(session_id, 'stopped'):
        return
    simulation = map_uuid_to_simulation(session_id)
    if not stop_user_simulation(simulation):
        send_current_status(simulation)


@socketio.on('reset_data')
def reset_data() -> None:
    session_id = dashboard_session()
    if not session_id:
        return disconnect()
    if cancel_pending_start(session_id, 'reset'):
        return
    simulation = map_uuid_to_simulation(session_id)
    if simulation:
        reset_user_data(simulation)
    else:
        socketio.emit('simulation_status', {'status': 'reset'}, to=request.sid)


@dashboard_routes.route('/received_data')
@role_required('user','admin')
def open_datatable():
    """Display the data table view with last 120 network traffic rows."""
    session_id = request.cookies.get('logged_in')
    simulation = map_uuid_to_simulation(session_id)
    simulator = simulation and simulation['data_simulator']
    rows = list(simulator.last_120_rows) if simulator else []
    frame = None
    if rows:
        frame = reorder_columns(decode_categorical_columns(pd.DataFrame(rows), simulator.le_encoders))
    return render_template('datatable.html', df_last_120=frame, current_email=get_session_email(session_id))


@dashboard_routes.route('/model_evaluation')
@role_required('user','admin')
def model_evaluation():
    """Display model evaluation information and architecture."""
    return render_template(
        'modelinfo.html',
        sha256_hash=calculate_sha256(model_file_path),
        current_email=get_session_email(request.cookies.get('logged_in')),
    )


@dashboard_routes.route('/download_model')
@role_required('user','admin')
def download_model():
    """Download the model file."""
    try:
        return send_file(model_file_path, as_attachment=True)
    except FileNotFoundError:
        return "Model checkpoint unavailable.", 404
    except OSError:
        logger.exception("Model download failed")
        return "Model download temporarily unavailable.", 503


@dashboard_routes.route('/dashboard')
@role_required('user','admin')
def dashboard() -> str:
    """Load the monitor immediately. Only Start needs the simulation resources."""
    return render_template('dashboard.html')


if __name__ == '__main__': # Run the application if the script is executed directly (not imported)
    app = Flask(__name__)
    app.register_blueprint(dashboard_routes)
    socketio.init_app(app)
    socketio.run(app, host='0.0.0.0', port=5000)
