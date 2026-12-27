/// <reference lib="webworker" />
import { argon2id } from 'hash-wasm';

interface Argon2WorkerRequest {
  id: number;
  password: string;
  salt: Uint8Array;
  memorySize: number;
  iterations: number;
  parallelism: number;
  hashLength: number;
}

self.onmessage = async (event: MessageEvent<Argon2WorkerRequest>) => {
  const { id, password, salt, memorySize, iterations, parallelism, hashLength } = event.data;
  try {
    const derived = await argon2id({
      password,
      salt,
      parallelism,
      iterations,
      memorySize,
      hashLength,
      outputType: 'binary',
    });
    const out = new Uint8Array(derived);
    self.postMessage({ id, ok: true, derived: out }, { transfer: [out.buffer] });
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err instanceof Error ? err.message : 'Argon2id derivation failed',
    });
  } finally {
    salt.fill(0);
  }
};
