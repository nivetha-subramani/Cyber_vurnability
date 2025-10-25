import re
import string
import numpy as np
from transformers import DistilBertTokenizer

class TextPreprocessor:
    def __init__(self):
        self.tokenizer = DistilBertTokenizer.from_pretrained('distilbert-base-uncased')
        
    def preprocess(self, text):
        """Preprocess and deobfuscate text"""
        # Convert to lowercase
        text = text.lower()
        
        # Handle obfuscated patterns
        text = self._deobfuscate_text(text)
        
        # Remove extra whitespace
        text = ' '.join(text.split())
        
        return text
    
    def _deobfuscate_text(self, text):
        """Deobfuscate common malware text patterns"""
        # Replace [dot] with .
        text = re.sub(r'\[dot\]', '.', text)
        
        # Handle leetspeak
        leet_dict = {
            '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's',
            '7': 't', '@': 'a', '$': 's', '!': 'i'
        }
        
        for char, replacement in leet_dict.items():
            text = text.replace(char, replacement)
        
        # Normalize IP addresses
        text = re.sub(r'(\d+)\[dot\](\d+)\[dot\](\d+)\[dot\](\d+)', 
                     r'\1.\2.\3.\4', text)
        
        # Remove special characters but keep basic punctuation
        text = re.sub(r'[^\w\s\.\-]', '', text)
        
        return text
    
    def tokenize(self, text):
        """Tokenize text for DistilBERT"""
        return self.tokenizer(
            text,
            padding=True,
            truncation=True,
            max_length=512,
            return_tensors='pt'
        )