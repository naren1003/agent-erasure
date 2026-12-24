"""Ed25519 signatures.""" 
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey 
from cryptography.hazmat.primitives import serialization 
from cryptography.exceptions import InvalidSignature 

def generate(): 
  sk = Ed25519PrivateKey.generate() 
  return sk, sk.public_key() 
def sign(sk: Ed25519PrivateKey, message: bytes) -> bytes: 
  return sk.sign(message) 
def verify(pk: Ed25519PublicKey, signature: bytes, message: bytes) -> bool: 
  try: 
    pk.verify(signature, message) 
    return True 
  except InvalidSignature: 
    return False 
def public_bytes(pk: Ed25519PublicKey) -> bytes: 
  return pk.public_bytes(serialization.Encoding.Raw, 
serialization.PublicFormat.Raw)