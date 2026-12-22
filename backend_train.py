import logging
import os

import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from sklearn.metrics import (accuracy_score, cohen_kappa_score, f1_score,
                             hamming_loss, matthews_corrcoef, precision_score,
                             recall_score)
from sklearn.model_selection import KFold
from torch.utils.data import DataLoader, Dataset, WeightedRandomSampler
from tqdm import tqdm

from traffic_data import fit_scaler, load_dataset, read_encoded, scale_features
from traffic_model import HIDDEN_LAYER_SIZE, SimpleNN

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Training hyperparameters
TRAINING_EPOCHS = 5  # Number of training epochs per fold
LEARNING_RATE = 0.001  # Learning rate for optimizer
KFOLD_SPLITS = 5  # Number of K-fold cross-validation splits
BATCH_SIZE = 32  # Batch size for training and evaluation
NORMAL_CLASS_WEIGHT = 5.0  # Give errors on normal traffic greater weight



def load_training_data(data_path=None):
    """Use exactly the feature encoding and scaling used by the dashboard."""
    frame, _, labels, _, _ = load_dataset(data_path)
    return frame, labels


# Dataset definition
class NetDataset(Dataset):
    def __init__(self, data):
        # Preload features and labels as tensors
        self.features = torch.tensor(data.drop(columns='label').to_numpy(), dtype=torch.float32)
        self.labels = torch.tensor(data['label'].values, dtype=torch.long)
    def __len__(self):
        return len(self.features)
    def __getitem__(self, idx):
        return self.features[idx], self.labels[idx] # Return features and labels as tensors


# Training function
def train(model, dl, loss_fn, opt, epochs, device):
    model.train()
    for epoch in range(epochs):
        running_loss = 0 # Initialize running loss to 0 for each epoch
        for data, target in tqdm(dl, desc=f"Epoch {epoch+1}/{epochs}"): # Iterate through the data loader
            data, target = data.to(device), target.to(device) # Move data and target to device (GPU or CPU)
            opt.zero_grad() # Clear the gradients
            output = model(data) # Forward pass
            loss = loss_fn(output, target)
            loss.backward() # Backward pass
            opt.step() # Update the weights
            running_loss += loss.item() # Accumulate the loss
        logger.info(f"Epoch [{epoch+1}/{epochs}], Loss: {running_loss/len(dl):.4f}")

# Evaluation function
def evaluate(model, dl, device, label_encoder=None):
    model.eval()
    preds, labels = [], [] # Initialize empty lists for predictions and labels
    with torch.no_grad():
        for data, lbls in tqdm(dl, desc="Evaluating"):
            data, lbls = data.to(device), lbls.to(device) # Move data and labels to device
            outputs = model(data) # Get model predictions
            preds.extend(torch.argmax(outputs, 1).cpu().numpy()) # Append the predicted labels 
            labels.extend(lbls.cpu().numpy()) # Append the true labels
    
    # Performance Metrics
    precision = precision_score(labels, preds, average='weighted', zero_division=0)
    recall = recall_score(labels, preds, average='weighted', zero_division=0)
    f1 = f1_score(labels, preds, average='weighted', zero_division=0)
    accuracy = accuracy_score(labels, preds)
    macro_f1 = f1_score(labels, preds, average='macro', zero_division=0)
    micro_f1 = f1_score(labels, preds, average='micro', zero_division=0)
    mcc = matthews_corrcoef(labels, preds)
    kappa = cohen_kappa_score(labels, preds)
    hamming = hamming_loss(labels, preds)

    logger.info(f"Weighted Precision: {precision:.4f}, Weighted Recall: {recall:.4f}, Weighted F1: {f1:.4f}")
    logger.info(f"Accuracy: {accuracy:.4f}, Macro F1: {macro_f1:.4f}, Micro F1: {micro_f1:.4f}")
    logger.info(f"MCC: {mcc:.4f}, Kappa: {kappa:.4f}, Hamming Loss: {hamming:.4f}")
    
    if label_encoder is not None:
        logger.info("Integer to label mapping: %s", dict(enumerate(label_encoder.classes_)))
    return {"accuracy": accuracy, "macro_f1": macro_f1, "weighted_f1": f1}


def fit_classifier(frame, labels, device):
    """Start each fit with independent weights, optimizer state and scaling."""
    scaler = fit_scaler(frame)
    dataset = NetDataset(scale_features(frame, scaler))
    counts = np.bincount(frame["label"])
    weights = 1.0 / counts[frame["label"]]
    sampler = WeightedRandomSampler(weights, len(weights), replacement=True)
    loader = DataLoader(dataset, batch_size=BATCH_SIZE, sampler=sampler)

    model = SimpleNN(frame.shape[1] - 1, HIDDEN_LAYER_SIZE, len(labels.classes_)).to(device)
    optimizer = optim.Adam(model.parameters(), lr=LEARNING_RATE)
    class_weights = torch.ones(len(labels.classes_), device=device)
    class_weights[labels.transform(["normal."])[0]] = NORMAL_CLASS_WEIGHT
    train(model, loader, nn.CrossEntropyLoss(weight=class_weights), optimizer, TRAINING_EPOCHS, device)
    return model, scaler


def validate_folds(frame, labels, device):
    scores = []
    folds = KFold(n_splits=KFOLD_SPLITS, shuffle=True, random_state=42)
    for fold, (train_idx, val_idx) in enumerate(folds.split(frame), start=1):
        logger.info("Fold %d/%d", fold, folds.n_splits)
        model, scaler = fit_classifier(frame.iloc[train_idx], labels, device)
        validation = NetDataset(scale_features(frame.iloc[val_idx], scaler))
        scores.append(evaluate(model, DataLoader(validation, batch_size=BATCH_SIZE), device, labels))
    return {key: float(np.mean([score[key] for score in scores])) for key in scores[0]}


def main():
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trained_nn_model.pth")
    if os.path.exists(model_path):
        logger.info("Scoring the existing checkpoint on the full input file.")
        frame, labels = load_training_data()
        model = SimpleNN(frame.shape[1] - 1, HIDDEN_LAYER_SIZE, len(labels.classes_)).to(device)
        checkpoint = torch.load(model_path, map_location=device, weights_only=True)
        model.load_state_dict(checkpoint["model_state_dict"])
        evaluate(model, DataLoader(NetDataset(frame), batch_size=BATCH_SIZE), device, labels)
        return

    frame, labels, _ = read_encoded()
    logger.info("Mean validation scores: %s", validate_folds(frame, labels, device))
    logger.info("Fitting the final model on all rows.")
    model, _ = fit_classifier(frame, labels, device)
    torch.save({"model_state_dict": model.state_dict()}, model_path)


if __name__ == "__main__":
    main()
