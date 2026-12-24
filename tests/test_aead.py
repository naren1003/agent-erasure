import pytest 
from agent_erasure.crypto import aead, sigs 
def test_aead_roundtrip_and_tamper():
  key = b"k" * 32 
  blob = aead.encrypt(key, b"hello", b"aad") 
  assert aead.decrypt(key, blob, b"aad") == b"hello" 
  with pytest.raises(Exception): 
    aead.decrypt(key, blob, b"other") 
def test_signatures(): 
  sk, pk = sigs.generate() 
  sig = sigs.sign(sk, b"message") 
  assert sigs.verify(pk, sig, b"message") 
  assert not sigs.verify(pk, sig, b"other message")