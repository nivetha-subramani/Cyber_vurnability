import torch
import torch.nn as nn
from transformers import DistilBertTokenizer, DistilBertModel, AdamW
from torch.utils.data import Dataset, DataLoader
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import matplotlib.pyplot as plt
import seaborn as sns
from .vulnerability_model import VulnerabilityClassifier
import json
import os

class VulnerabilityDataset(Dataset):
    def __init__(self, texts, vuln_labels, severity_labels, tokenizer, max_length=512):
        self.texts = texts
        self.vuln_labels = vuln_labels
        self.severity_labels = severity_labels
        self.tokenizer = tokenizer
        self.max_length = max_length
    
    def __len__(self):
        return len(self.texts)
    
    def __getitem__(self, idx):
        text = str(self.texts[idx])
        vuln_label = self.vuln_labels[idx]
        severity_label = self.severity_labels[idx]
        
        encoding = self.tokenizer(
            text,
            truncation=True,
            padding='max_length',
            max_length=self.max_length,
            return_tensors='pt'
        )
        
        return {
            'input_ids': encoding['input_ids'].flatten(),
            'attention_mask': encoding['attention_mask'].flatten(),
            'vuln_labels': torch.tensor(vuln_label, dtype=torch.long),
            'severity_labels': torch.tensor(severity_label, dtype=torch.long)
        }

class ModelTrainer:
    def __init__(self, model_name='distilbert-base-uncased', num_vuln_classes=5, num_severity_classes=3):
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.tokenizer = DistilBertTokenizer.from_pretrained(model_name)
        self.model = VulnerabilityClassifier(num_vuln_classes=num_vuln_classes, num_severity_classes=num_severity_classes)
        self.model.to(self.device)
        
        self.vuln_types = ['RCE', 'DoS', 'SQL Injection', 'XSS', 'Fileless Malware']
        self.severity_levels = ['Low', 'Medium', 'High']
        
    def load_sample_data(self):
        """Create sample training data for demonstration"""
        sample_texts = [
            "Remote code execution vulnerability in web application allows attackers to execute arbitrary commands",
            "Denial of service attack possible through buffer overflow in network service",
            "SQL injection vulnerability in login form allows database manipulation",
            "Cross-site scripting vulnerability found in comment section",
            "Fileless malware detected in memory using PowerShell scripts",
            "Ransomware attack targeting banking applications with encryption",
            "DDoS attack possible through ping of death implementation",
            "Blind SQL injection in search functionality",
            "XSS vulnerability in user profile page",
            "Memory-based malware without file system traces"
        ]
        
        vuln_labels = [0, 1, 2, 3, 4, 0, 1, 2, 3, 4]  # Corresponding to vuln_types
        severity_labels = [2, 2, 2, 1, 2, 2, 2, 1, 1, 2]  # 0:Low, 1:Medium, 2:High
        
        return sample_texts, vuln_labels, severity_labels
    
    def train(self, epochs=10, batch_size=2, learning_rate=2e-5):
        """Train the model"""
        print("Loading training data...")
        texts, vuln_labels, severity_labels = self.load_sample_data()
        
        # Split data
        train_texts, val_texts, train_vuln, val_vuln, train_sev, val_sev = train_test_split(
            texts, vuln_labels, severity_labels, test_size=0.2, random_state=42
        )
        
        # Create datasets
        train_dataset = VulnerabilityDataset(train_texts, train_vuln, train_sev, self.tokenizer)
        val_dataset = VulnerabilityDataset(val_texts, val_vuln, val_sev, self.tokenizer)
        
        # Create data loaders
        train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
        val_loader = DataLoader(val_dataset, batch_size=batch_size)
        
        # Optimizer and loss functions
        optimizer = AdamW(self.model.parameters(), lr=learning_rate)
        vuln_criterion = nn.CrossEntropyLoss()
        severity_criterion = nn.CrossEntropyLoss()
        
        print("Starting training...")
        train_losses = []
        val_accuracies = []
        
        for epoch in range(epochs):
            # Training phase
            self.model.train()
            total_train_loss = 0
            
            for batch in train_loader:
                optimizer.zero_grad()
                
                input_ids = batch['input_ids'].to(self.device)
                attention_mask = batch['attention_mask'].to(self.device)
                vuln_labels = batch['vuln_labels'].to(self.device)
                severity_labels = batch['severity_labels'].to(self.device)
                
                outputs = self.model(input_ids, attention_mask)
                
                vuln_loss = vuln_criterion(outputs['vuln_logits'], vuln_labels)
                severity_loss = severity_criterion(outputs['severity_logits'], severity_labels)
                total_loss = vuln_loss + severity_loss
                
                total_loss.backward()
                optimizer.step()
                
                total_train_loss += total_loss.item()
            
            avg_train_loss = total_train_loss / len(train_loader)
            train_losses.append(avg_train_loss)
            
            # Validation phase
            self.model.eval()
            all_preds = []
            all_labels = []
            
            with torch.no_grad():
                for batch in val_loader:
                    input_ids = batch['input_ids'].to(self.device)
                    attention_mask = batch['attention_mask'].to(self.device)
                    vuln_labels = batch['vuln_labels'].to(self.device)
                    
                    outputs = self.model(input_ids, attention_mask)
                    preds = torch.argmax(outputs['vuln_logits'], dim=1)
                    
                    all_preds.extend(preds.cpu().numpy())
                    all_labels.extend(vuln_labels.cpu().numpy())
            
            val_accuracy = accuracy_score(all_labels, all_preds)
            val_accuracies.append(val_accuracy)
            
            print(f'Epoch {epoch+1}/{epochs}:')
            print(f'  Train Loss: {avg_train_loss:.4f}')
            print(f'  Val Accuracy: {val_accuracy:.4f}')
        
        # Save model
        self.save_model()
        
        # Plot training history
        self.plot_training_history(train_losses, val_accuracies)
        
        return train_losses, val_accuracies
    
    def save_model(self, path='saved_models/vulnerability_model.pth'):
        """Save trained model"""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        torch.save(self.model.state_dict(), path)
        print(f"Model saved to {path}")
    
    def plot_training_history(self, train_losses, val_accuracies):
        """Plot training history"""
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4))
        
        ax1.plot(train_losses, label='Training Loss')
        ax1.set_title('Training Loss')
        ax1.set_xlabel('Epoch')
        ax1.set_ylabel('Loss')
        ax1.legend()
        
        ax2.plot(val_accuracies, label='Validation Accuracy', color='orange')
        ax2.set_title('Validation Accuracy')
        ax2.set_xlabel('Epoch')
        ax2.set_ylabel('Accuracy')
        ax2.legend()
        
        plt.tight_layout()
        plt.savefig('training_history.png')
        plt.show()

if __name__ == "__main__":
    trainer = ModelTrainer()
    trainer.train(epochs=5, batch_size=2)