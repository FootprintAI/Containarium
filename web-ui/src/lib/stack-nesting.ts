// Stacks that run Docker inside the box. On an LXC box Docker needs nesting,
// and a create requests nesting only with the Podman opt-in, which is off by
// default (#4568). Keep in step with stacks.NeedsNesting in pkg/core/stacks.
const NESTING_STACK_IDS = ['docker', 'gpu-docker', 'kind-kubeflow'];

/** True when the stack cannot work on an LXC box created without Podman. */
export function stackNeedsPodman(stackId: string): boolean {
  return NESTING_STACK_IDS.includes(stackId);
}

/** What the create form says when it refuses such a stack without Podman. */
export function stackNeedsPodmanMessage(stackId: string): string {
  return `The "${stackId}" stack runs Docker inside the box, which needs nesting. Tick "Enable Podman" to create it (with the default daemon policy that makes the box privileged and is allowed for admins only), or pick another stack.`;
}
