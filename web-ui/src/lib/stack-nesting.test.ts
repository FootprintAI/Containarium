import { describe, it, expect } from 'vitest';
import { stackNeedsPodman, stackNeedsPodmanMessage } from './stack-nesting';

// Mirrors stacks.NeedsNesting in pkg/core/stacks (#4568): a stack that runs
// Docker inside the box needs nesting on an LXC container, which a create
// requests only with the Podman opt-in.
describe('stackNeedsPodman', () => {
  it.each(['docker', 'gpu-docker', 'kind-kubeflow'])('%s needs the Podman opt-in', (id) => {
    expect(stackNeedsPodman(id)).toBe(true);
  });

  it.each(['', 'fullstack', 'gpu', 'nodejs', 'no-such-stack'])('%s does not', (id) => {
    expect(stackNeedsPodman(id)).toBe(false);
  });

  it('the refusal names the stack and the checkbox', () => {
    const msg = stackNeedsPodmanMessage('docker');
    expect(msg).toContain('docker');
    expect(msg).toContain('Enable Podman');
  });
});
