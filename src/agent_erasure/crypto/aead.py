"""Authenticated encryption (ChaCha20-Poly1305) with a random nonce.""" 
import os 
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 

def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes: 
  nonce = os.urandom(12) 
  return nonce + ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad) 

def decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes: 
  nonce, ciphertext = blob[:12], blob[12:] 
  return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)