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

// Signal immediately that the ES module worker loaded and executed successfully.
self.postMessage({ id: 0, ready: true });

self.onmessage = async (event: MessageEvent<Argon2WorkerRequest>) => {
  const { id, password, salt, memorySize, iterations, parallelism, hashLength } = event.data;
  const saltBuf = salt instanceof Uint8Array ? salt : new Uint8Array(salt);
  try {
    const derived = await argon2id({
      password,
      salt: saltBuf,
      parallelism,
      iterations,
      memorySize,
      hashLength,
      outputType: 'binary',
    });
    const out = new Uint8Array(derived);
    // Use classic transferable array form for maximum compatibility across Android WebViews.
    self.postMessage({ id, ok: true, derived: out }, [out.buffer]);
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err instanceof Error ? err.message : 'Argon2id derivation failed',
    });
  } finally {
    saltBuf.fill(0);
  }
};
