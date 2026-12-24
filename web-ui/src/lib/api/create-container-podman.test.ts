import { describe, it, expect } from 'vitest';
import type { AxiosInstance, InternalAxiosRequestConfig } from 'axios';
import { ContaineriumClient } from './client';

// The create request must not ask for Podman unless the caller did (#4568):
// Podman makes the box privileged where the daemon allows it.
async function sentEnablePodman(enablePodman?: boolean): Promise<unknown> {
  const client = new ContaineriumClient({ id: 's', name: 's', endpoint: 'https://daemon.example.com', token: 't', addedAt: 0 });
  let body: Record<string, unknown> = {};
  const http = (client as unknown as { client: AxiosInstance }).client;
  http.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    body = JSON.parse(config.data as string);
    return { data: {}, status: 200, statusText: 'OK', headers: {}, config };
  };
  await client.createContainer({ username: 'alice', enablePodman });
  return body.enable_podman;
}

describe('createContainer enable_podman', () => {
  it('is false when the caller leaves it out', async () => {
    expect(await sentEnablePodman()).toBe(false);
  });

  it('is sent as given', async () => {
    expect(await sentEnablePodman(true)).toBe(true);
    expect(await sentEnablePodman(false)).toBe(false);
  });
});
