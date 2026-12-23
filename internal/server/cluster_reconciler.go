//go:build !containarium_client

package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/footprintai/containarium/internal/auth"
	clusterstore "github.com/footprintai/containarium/internal/cluster"
	clustercore "github.com/footprintai/containarium/pkg/core/cluster"
	pb "github.com/footprintai/containarium/pkg/pb/containarium/v1"
)

// ClusterReconciler converges managed-cluster records (#1414): it
// reads desired state from the store, observes VMs on the host, and
// executes whatever the pure clustercore.Decide returns. All policy
// lives in Decide; this loop is plumbing plus bookkeeping (node rows,
// scale events, state transitions).
//
// One pass is idempotent and crash-safe: nothing here holds state
// between ticks, so a daemon restart resumes wherever the store and
// the host actually are.
type ClusterReconciler struct {
	store clusterstore.Store
	mgr   *clustercore.Manager

	// deployCA pushes the autoscaler credential and bootstraps it onto a
	// cluster. A field so the re-mint pass can be tested without a host.
	deployCA func(tenant, clusterName string, d clustercore.CADeploy, creds clustercore.CACredentials) error

	// admit is the CPU-admission seam (nil = no gate, unit tests).
	// Refusals are recorded as events, never silent. The returned release
	// func (#1588) must be called once this reconciler's own provisioning
	// attempt concludes — see admitSize.
	admit func(owner, cpu string) (release func(), err error)

	// publish allocates/records the external API endpoint for a
	// cluster whose control plane is up; unpublish reverses it.
	// Seamed for tests; production wires the passthrough route.
	publish   func(ctx context.Context, c *clusterstore.Cluster, cpIP string) (string, error)
	unpublish func(ctx context.Context, c *clusterstore.Cluster) error

	// advertiseHost is the host part of the address publish hands out,
	// recorded by WireEndpointPublisher. It must be a subject-alt-name
	// on the control plane's certificate, or the kubeconfig we give the
	// tenant cannot verify against the endpoint it dials (#1464).
	advertiseHost string

	// vpaDisabled turns off VPA deployment (CONTAINARIUM_CLUSTER_VPA=false);
	// default is on — pod vertical autoscaling is a P0 story (#1416).
	vpaDisabled bool

	// caAddr + mintCACert enable autoscaler deployment onto each
	// cluster's control plane (#1415, mTLS transport). Nil mint =
	// clusters run without an autoscaler (reconciler still converges
	// to min).
	caAddr     string
	mintCACert func(owner, name, id string) (clustercore.CACredentials, error)

	// caScaleDownDelay / caScaleDownUnneeded override the autoscaler's
	// scale-down timers; zero = stock. See SetCAScaleDown.
	caScaleDownDelay    time.Duration
	caScaleDownUnneeded time.Duration

	interval time.Duration
}

// NewClusterReconciler wires the loop. publish/unpublish may be nil
// (endpoint stays the CP IP; nothing to reverse).
func NewClusterReconciler(store clusterstore.Store, mgr *clustercore.Manager) *ClusterReconciler {
	r := &ClusterReconciler{store: store, mgr: mgr, interval: 15 * time.Second}
	if mgr != nil {
		r.deployCA = mgr.DeployCA
	}
	return r
}

// SetAdmission wires the CPU-admission gate.
func (r *ClusterReconciler) SetAdmission(f func(owner, cpu string) (release func(), err error)) {
	r.admit = f
}

// SetVPADisabled turns off VPA deployment into new clusters.
func (r *ClusterReconciler) SetVPADisabled(v bool) { r.vpaDisabled = v }

// SetCADeployer wires autoscaler deployment: providerAddr is the
// daemon's CA-provider mTLS listener as reachable from cluster VMs,
// mint issues each cluster's client credential.
func (r *ClusterReconciler) SetCADeployer(providerAddr string, mint func(owner, name, id string) (clustercore.CACredentials, error)) {
	r.caAddr, r.mintCACert = providerAddr, mint
}

// SetCAScaleDown overrides the autoscaler's scale-down-delay-after-add and
// scale-down-unneeded-time for clusters deployed from now on. Zero keeps the
// stock 10m. Meant for test lanes (CONTAINARIUM_CLUSTER_CA_SCALE_DOWN_*),
// where the stock ~20m between a scale-up and the surplus node's removal is
// pure waiting.
func (r *ClusterReconciler) SetCAScaleDown(delayAfterAdd, unneededTime time.Duration) {
	r.caScaleDownDelay, r.caScaleDownUnneeded = delayAfterAdd, unneededTime
}

// parseCAScaleDownEnv reads CONTAINARIUM_CLUSTER_CA_SCALE_DOWN_DELAY_AFTER_ADD
// and CONTAINARIUM_CLUSTER_CA_SCALE_DOWN_UNNEEDED_TIME as Go durations. Unset
// means zero (stock timers); a set value must be a positive duration, so a
// typo fails loudly instead of silently running with defaults.
func parseCAScaleDownEnv(getenv func(string) string) (delayAfterAdd, unneededTime time.Duration, err error) {
	parse := func(key string) (time.Duration, error) {
		v := getenv(key)
		if v == "" {
			return 0, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("%s=%q: %w", key, v, err)
		}
		if d <= 0 {
			return 0, fmt.Errorf("%s=%q: must be a positive duration (unset it for the stock timer)", key, v)
		}
		return d, nil
	}
	if delayAfterAdd, err = parse("CONTAINARIUM_CLUSTER_CA_SCALE_DOWN_DELAY_AFTER_ADD"); err != nil {
		return 0, 0, err
	}
	if unneededTime, err = parse("CONTAINARIUM_CLUSTER_CA_SCALE_DOWN_UNNEEDED_TIME"); err != nil {
		return 0, 0, err
	}
	return delayAfterAdd, unneededTime, nil
}

// SetEndpointPublisher wires endpoint publish/unpublish.
func (r *ClusterReconciler) SetEndpointPublisher(
	publish func(ctx context.Context, c *clusterstore.Cluster, cpIP string) (string, error),
	unpublish func(ctx context.Context, c *clusterstore.Cluster) error,
) {
	r.publish, r.unpublish = publish, unpublish
}

// ReadKubeconfig implements the ClusterServer's KubeconfigReader seam:
// read on demand from the CP VM, rewritten to the published endpoint,
// never persisted.
func (r *ClusterReconciler) ReadKubeconfig(ctx context.Context, c *clusterstore.Cluster) (string, error) {
	return r.mgr.Kubeconfig(c.Owner, c.Name, c.APIEndpoint)
}

// NodeCapable is the create-time capability probe for one isolation
// class (#1429): the seam carries the class and the probe dispatches
// on it — a VM cluster needs VM capability, a container cluster needs
// the container-node preconditions, never both.
func (r *ClusterReconciler) NodeCapable(iso clusterstore.Isolation) error {
	if coreIsolation(iso) == clustercore.IsolationContainer {
		return r.mgr.ContainerNodeCapable()
	}
	return r.mgr.VMCapable()
}

// coreIsolation maps the stored class onto the provisioning seam's.
// Anything that is not the explicit weaker class provisions VMs.
func coreIsolation(i clusterstore.Isolation) clustercore.Isolation {
	if i.OrDefault() == clusterstore.IsolationContainer {
		return clustercore.IsolationContainer
	}
	return clustercore.IsolationVM
}

// Run ticks until ctx ends.
func (r *ClusterReconciler) Run(ctx context.Context) {
	log.Printf("[cluster] reconciler running (interval %v)", r.interval)
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.ReconcileOnce(ctx)
		}
	}
}

// ReconcileOnce runs one pass over every cluster.
func (r *ClusterReconciler) ReconcileOnce(ctx context.Context) {
	clusters, err := r.store.List(ctx, "")
	if err != nil {
		log.Printf("[cluster] reconcile: list: %v", err)
		return
	}
	for _, c := range clusters {
		if err := r.reconcileCluster(ctx, c); err != nil {
			log.Printf("[cluster] reconcile %q/%q: %v", c.Owner, c.Name, err)
			// Provisioning failures surface on the record; the next
			// pass retries (interval = natural backoff).
			_ = r.store.SetState(ctx, c.Owner, c.Name, clusterstore.StateError, err.Error())
		}
	}
	if fresh, err := r.store.List(ctx, ""); err == nil {
		r.remintCAIdentities(ctx, fresh)
		r.forceCADeploys(ctx, fresh)
	}
}

// forceCADeploys re-deploys each ready cluster whose last deploy predates the
// restart-on-change bootstrap (#3720). Those clusters are already bound to the
// id-bearing credential, so the re-mint pass skips them; without this pass the
// running autoscaler could keep a credential the cluster no longer accepts.
// Like the re-mint pass it never sets a cluster to ERROR, and it logs how many
// are still behind.
func (r *ClusterReconciler) forceCADeploys(ctx context.Context, clusters []*clusterstore.Cluster) {
	if r.mintCACert == nil || r.deployCA == nil {
		return
	}
	behind := 0
	for _, c := range clusters {
		if c.State != clusterstore.StateReady || !c.CAIDBound || c.CADeployGen >= clusterstore.CADeployGeneration {
			continue
		}
		creds, err := r.mintCACert(c.Owner, c.Name, c.ID)
		if err != nil {
			behind++
			log.Printf("[cluster] forced CA deploy %q/%q: %v", c.Owner, c.Name, err)
			continue
		}
		deploy := clustercore.CADeploy{
			ProviderAddr:           r.caAddr,
			ScaleDownDelayAfterAdd: r.caScaleDownDelay,
			ScaleDownUnneededTime:  r.caScaleDownUnneeded,
		}
		if err := r.deployCA(c.Owner, c.Name, deploy, creds); err != nil {
			behind++
			log.Printf("[cluster] forced CA deploy %q/%q: deploy: %v", c.Owner, c.Name, err)
			continue
		}
		r.markCADeployed(ctx, c)
		log.Printf("[cluster] forced CA deploy %q/%q to restart the autoscaler on the current credential", c.Owner, c.Name)
	}
	if behind > 0 {
		log.Printf("[cluster] CA deploy generation: %d ready cluster(s) still behind generation %d", behind, clusterstore.CADeployGeneration)
	}
}

// markCADeployed records a successful autoscaler deploy: the credential now
// carries the cluster id, and the deploy ran with the current bootstrap
// generation (#3689, #3720). A failure is logged, not returned: the deploy
// already happened, and the next pass retries the markers.
func (r *ClusterReconciler) markCADeployed(ctx context.Context, c *clusterstore.Cluster) {
	if !c.CAIDBound {
		if err := r.store.SetCAIDBound(ctx, c.Owner, c.Name); err != nil {
			log.Printf("[cluster] %q/%q: record CA identity: %v", c.Owner, c.Name, err)
		}
	}
	if c.CADeployGen != clusterstore.CADeployGeneration {
		if err := r.store.SetCADeployGen(ctx, c.Owner, c.Name, clusterstore.CADeployGeneration); err != nil {
			log.Printf("[cluster] %q/%q: record CA deploy generation: %v", c.Owner, c.Name, err)
		}
	}
}

// remintCAIdentities moves every ready cluster that is still on the legacy
// name-only autoscaler subject onto the id-bearing credential (#3689 stage 3a).
// It is separate from the settle path and never sets a cluster to ERROR: a
// failed re-mint is logged and retried next pass, and the cluster keeps the
// credential it has. It logs how many ready clusters remain on the legacy
// subject, so the window can be seen closing.
func (r *ClusterReconciler) remintCAIdentities(ctx context.Context, clusters []*clusterstore.Cluster) {
	if r.mintCACert == nil || r.deployCA == nil {
		return
	}
	remaining := 0
	for _, c := range clusters {
		if c.State != clusterstore.StateReady || c.CAIDBound {
			continue
		}
		creds, err := r.mintCACert(c.Owner, c.Name, c.ID)
		if err != nil {
			remaining++
			log.Printf("[cluster] re-mint %q/%q: %v", c.Owner, c.Name, err)
			continue
		}
		deploy := clustercore.CADeploy{
			ProviderAddr:           r.caAddr,
			ScaleDownDelayAfterAdd: r.caScaleDownDelay,
			ScaleDownUnneededTime:  r.caScaleDownUnneeded,
		}
		if err := r.deployCA(c.Owner, c.Name, deploy, creds); err != nil {
			remaining++
			log.Printf("[cluster] re-mint %q/%q: deploy: %v", c.Owner, c.Name, err)
			continue
		}
		r.markCADeployed(ctx, c)
		log.Printf("[cluster] re-minted %q/%q onto the id-bearing autoscaler credential", c.Owner, c.Name)
	}
	if remaining > 0 {
		log.Printf("[cluster] CA identity: %d ready cluster(s) still on the name-only subject", remaining)
	}
}

func desiredFrom(c *clusterstore.Cluster) clustercore.Desired {
	d := clustercore.Desired{
		Tenant:   c.Owner,
		Cluster:  c.Name,
		Deleting: c.State == clusterstore.StateDeleting,
	}
	// A record stored before the node-count bounds existed (or written some
	// other way) must not make Decide plan an unbounded number of actions:
	// plan from the clamped groups, the same ones the readiness count and
	// the autoscaler provider read.
	groups, clamped := clusterstore.BoundedGroups(c.NodeGroups)
	if clamped && noteClamped(c) {
		log.Printf("[cluster] WARNING %q/%q: stored node groups exceed the node bounds (%d per group, %d in total); planning with clamped counts",
			c.Owner, c.Name, clusterstore.MaxNodesPerGroup, clusterstore.MaxNodesTotal)
	}
	for _, g := range groups {
		// Decide's Min is the CREATION target: the autoscaler-owned
		// target size clamped into [min, max] (#1415). Decide itself
		// stays scale-up-only; explicit removals go through the CA
		// provider's DeleteNodes.
		d.Groups = append(d.Groups, clustercore.DesiredGroup{
			Name: g.Name, Min: int(g.EffectiveTarget()), Max: int(g.MaxNodes),
			CPU: g.Size.CPU, Memory: g.Size.Memory, Disk: g.Size.Disk,
		})
	}
	return d
}

// expectedNodes is how many Ready nodes make the cluster READY: the control
// plane plus every group's creation target, from the same clamped groups the
// plan uses, so a clamped record can become READY.
func expectedNodes(c *clusterstore.Cluster) int {
	groups, _ := clusterstore.BoundedGroups(c.NodeGroups)
	expected := 1 // control plane
	for _, g := range groups {
		expected += int(g.EffectiveTarget())
	}
	return expected
}

// clampWarned remembers which stored records have been logged as clamped, so
// the warning appears once per record per daemon process, not on every
// reconcile pass. Only records over the node bounds are ever added.
var clampWarned sync.Map

// noteClamped reports whether c's clamp has not been logged yet, and marks it
// logged.
func noteClamped(c *clusterstore.Cluster) bool {
	key := c.ID + "|" + c.Owner + "/" + c.Name
	_, seen := clampWarned.LoadOrStore(key, struct{}{})
	return !seen
}

// cpSize is the control-plane VM's fixed size — platform overhead,
// deliberately not part of any tenant node group.
var cpSize = clustercore.DesiredGroup{CPU: "2", Memory: "4GB", Disk: "40GB"}

func (r *ClusterReconciler) reconcileCluster(ctx context.Context, c *clusterstore.Cluster) error {
	observed, err := r.mgr.Observe(c.Owner, c.Name)
	if err != nil {
		return fmt.Errorf("observe: %w", err)
	}
	// Desired is read AFTER the observation, never before.
	//
	// ReconcileOnce lists every cluster once, so the record reaching
	// this function can be arbitrarily old — as old as all the
	// preceding clusters' work in the same pass, and provisioning
	// blocks on a multi-minute WaitReady. Deriving Desired from that
	// snapshot and pairing it with a fresh observation is the #1498
	// resurrect race in its remaining form: a scale-down landing in
	// between yields a target that still counts a node the observation
	// no longer sees, and Decide rebuilds it.
	//
	// Reading the record last cannot produce that pairing. The worst
	// case becomes a target LOWER than the observation, which Decide
	// leaves alone (it only creates up to Min, never scales down) and
	// the autoscaler resolves.
	//
	// A record that cannot be re-read falls back to the snapshot: that
	// is the status quo, not a new failure, and refusing to reconcile
	// on a transient store error would be worse.
	if fresh, ferr := r.store.Get(ctx, c.Owner, c.Name); ferr == nil && fresh != nil {
		c = fresh
	}
	desired := desiredFrom(c)
	iso := coreIsolation(c.NodeIsolation)
	actions := clustercore.Decide(desired, observed)

	groupByName := make(map[string]clustercore.DesiredGroup, len(desired.Groups))
	for _, g := range desired.Groups {
		groupByName[g.Name] = g
	}

	for _, act := range actions {
		switch act.Kind {
		case clustercore.ActionCreateCP:
			release, err := r.admitSize(c, cpSize, "control-plane")
			if err != nil {
				return nil // refusal recorded; retry next pass
			}
			cpIP, err := r.mgr.ProvisionCP(c.Owner, c.Name, iso, cpSize, r.controlPlaneSANs())
			release() // #1588: release once the attempt concludes, success or failure
			if err != nil {
				return fmt.Errorf("provision control plane: %w", err)
			}
			_ = r.store.UpsertNode(ctx, &clusterstore.Node{
				Owner: c.Owner, Cluster: c.Name, VMName: act.Name,
				Role: clusterstore.RoleControlPlane, State: clusterstore.NodeStateReady,
				CreatedAt: time.Now().UTC(),
			})
			log.Printf("[cluster] %q/%q: control plane up at %s", c.Owner, c.Name, cpIP)

		case clustercore.ActionCreateWorker:
			g := groupByName[act.Group]
			release, err := r.admitSize(c, g, act.Group)
			if err != nil {
				return nil // refusal recorded; retry next pass
			}
			cpIP, err := r.mgr.CPIP(c.Owner, c.Name)
			if err != nil {
				release() // #1588: nothing to provision after all
				return fmt.Errorf("control-plane IP: %w", err)
			}
			err = r.mgr.ProvisionWorker(c.Owner, c.Name, iso, g, act.Name, cpIP)
			release() // #1588: release once the attempt concludes, success or failure
			if err != nil {
				return fmt.Errorf("provision worker %s: %w", act.Name, err)
			}
			_ = r.store.UpsertNode(ctx, &clusterstore.Node{
				Owner: c.Owner, Cluster: c.Name, VMName: act.Name,
				Role: clusterstore.RoleWorker, Group: act.Group,
				State: clusterstore.NodeStateProvisioning, CreatedAt: time.Now().UTC(),
			})
			_ = r.store.AppendEvent(ctx, c.Owner, c.Name, clusterstore.Event{
				At: time.Now().UTC(), Kind: clusterstore.EventScaleUp,
				Group: act.Group, Reason: "reconciler: group below min_nodes",
			})

		case clustercore.ActionStartVM:
			if err := r.mgr.StartVM(act.Name); err != nil {
				return fmt.Errorf("start %s: %w", act.Name, err)
			}

		case clustercore.ActionDeleteVM:
			if err := r.mgr.DeleteVM(act.Name); err != nil {
				return fmt.Errorf("delete %s: %w", act.Name, err)
			}
			_ = r.store.DeleteNode(ctx, c.Owner, c.Name, act.Name)
		}
	}

	if desired.Deleting {
		// Torn down when nothing is left on the host: drop the
		// endpoint and the rows — the name becomes reusable and a
		// re-created cluster starts empty.
		observed, err := r.mgr.Observe(c.Owner, c.Name)
		if err != nil {
			return fmt.Errorf("observe after teardown: %w", err)
		}
		if observed.CP == nil && len(observed.Workers) == 0 {
			if r.unpublish != nil {
				if err := r.unpublish(ctx, c); err != nil {
					return fmt.Errorf("unpublish endpoint: %w", err)
				}
			}
			if err := r.store.Delete(ctx, c.Owner, c.Name); err != nil {
				return fmt.Errorf("delete record: %w", err)
			}
			log.Printf("[cluster] %q/%q: deleted", c.Owner, c.Name)
		}
		return nil
	}

	return r.settleState(ctx, c)
}

// admitSize runs the CPU-admission gate for one VM-sized request; a
// refusal is recorded as a REFUSED scale event (loud, never clamped).
//
// #1588: the returned release must be called by admitSize's own caller once
// its ProvisionCP/ProvisionWorker attempt concludes, success or failure —
// same admit-then-release contract every other admission call site follows.
// The nil-admit and refused paths hand back a no-op so callers can defer it
// unconditionally without a nil check.
func (r *ClusterReconciler) admitSize(c *clusterstore.Cluster, g clustercore.DesiredGroup, what string) (release func(), err error) {
	if r.admit == nil {
		return func() {}, nil
	}
	release, err = r.admit(c.Owner, g.CPU)
	if err != nil {
		_ = r.store.AppendEvent(context.Background(), c.Owner, c.Name, clusterstore.Event{
			At: time.Now().UTC(), Kind: clusterstore.EventRefused,
			Group: what, Reason: fmt.Sprintf("admission refused %s cpu=%s: %v", what, g.CPU, err),
		})
		return func() {}, err
	}
	if release == nil {
		release = func() {}
	}
	return release, nil
}

// settleState publishes the endpoint once the CP is up and flips the
// record to READY when the cluster's own API reports every expected
// node Ready.
func (r *ClusterReconciler) settleState(ctx context.Context, c *clusterstore.Cluster) error {
	observed, err := r.mgr.Observe(c.Owner, c.Name)
	if err != nil {
		return fmt.Errorf("observe: %w", err)
	}
	if observed.CP == nil || !observed.CP.Running {
		return nil // still converging; nothing to settle
	}

	if c.APIEndpoint == "" {
		cpIP, err := r.mgr.CPIP(c.Owner, c.Name)
		if err != nil {
			return fmt.Errorf("control-plane IP: %w", err)
		}
		endpoint := cpIP + ":6443"
		if r.publish != nil {
			endpoint, err = r.publish(ctx, c, cpIP)
			if err != nil {
				return fmt.Errorf("publish endpoint: %w", err)
			}
		}
		if err := r.store.SetEndpoint(ctx, c.Owner, c.Name, endpoint); err != nil {
			return fmt.Errorf("record endpoint: %w", err)
		}
		c.APIEndpoint = endpoint
	}

	// VPA rides the settle path: a transient deploy failure retries
	// every pass until READY; DeployVPA is idempotent and never
	// rotates a deployed webhook secret.
	if !r.vpaDisabled && c.State != clusterstore.StateReady {
		if err := r.mgr.DeployVPA(c.Owner, c.Name); err != nil {
			return fmt.Errorf("deploy VPA: %w", err)
		}
	}

	// The autoscaler rides the settle path too: DeployCA is idempotent.
	if r.mintCACert != nil && r.deployCA != nil && c.State != clusterstore.StateReady {
		creds, err := r.mintCACert(c.Owner, c.Name, c.ID)
		if err != nil {
			return fmt.Errorf("mint autoscaler credential: %w", err)
		}
		deploy := clustercore.CADeploy{
			ProviderAddr:           r.caAddr,
			ScaleDownDelayAfterAdd: r.caScaleDownDelay,
			ScaleDownUnneededTime:  r.caScaleDownUnneeded,
		}
		if err := r.deployCA(c.Owner, c.Name, deploy, creds); err != nil {
			return fmt.Errorf("deploy autoscaler: %w", err)
		}
		r.markCADeployed(ctx, c)
	}

	expected := expectedNodes(c)
	ready, err := r.mgr.ReadyNodes(c.Owner, c.Name)
	if err != nil {
		return nil // API not up yet; try next pass
	}
	if ready >= expected && c.State != clusterstore.StateReady {
		if err := r.store.SetState(ctx, c.Owner, c.Name, clusterstore.StateReady, ""); err != nil {
			return err
		}
		// Worker rows ride along: the cluster API says they joined.
		nodes, _ := r.store.ListNodes(ctx, c.Owner, c.Name)
		for _, n := range nodes {
			if n.State != clusterstore.NodeStateReady {
				n.State = clusterstore.NodeStateReady
				_ = r.store.UpsertNode(ctx, n)
			}
		}
		log.Printf("[cluster] %q/%q: READY (%d nodes)", c.Owner, c.Name, ready)
	} else if ready < expected && c.State == clusterstore.StateReady {
		if err := r.store.SetState(ctx, c.Owner, c.Name, clusterstore.StateDegraded,
			fmt.Sprintf("%d of %d expected nodes Ready", ready, expected)); err != nil {
			return err
		}
	}
	return nil
}

// --- endpoint publishing over the passthrough surface ------------------

// controlPlaneSANs are the extra subject-alt-names the API server
// certificate must carry. The node's own IP is added by the manager;
// this adds the published endpoint's host, which is what a tenant's
// kubeconfig actually dials (#1464). Empty until
// WireEndpointPublisher runs — with no published endpoint there is no
// extra name to cover.
func (r *ClusterReconciler) controlPlaneSANs() []string {
	if r.advertiseHost == "" {
		return nil
	}
	return []string{r.advertiseHost}
}

// WireEndpointPublisher connects the reconciler to the durable
// passthrough surface (design: create flow step 3): allocate an
// external port from portRange, DNAT it to <cp>:6443, and record
// <advertiseAddr>:<port> as the cluster's API endpoint. Invoked with
// the _system identity — this is a daemon-internal reconciler path.
func (r *ClusterReconciler) WireEndpointPublisher(network *NetworkServer, advertiseAddr, portRange string) error {
	// Recorded here rather than through a setter of its own: a SAN for
	// an endpoint nobody publishes is worse than no SAN, so the two
	// stay welded to one call.
	r.advertiseHost = advertiseAddr
	lo, hi, err := parsePortRange(portRange)
	if err != nil {
		return err
	}
	r.publish = func(ctx context.Context, c *clusterstore.Cluster, cpIP string) (string, error) {
		port, err := r.freeClusterPort(ctx, lo, hi)
		if err != nil {
			return "", err
		}
		sysCtx := auth.ContextWithSystemIdentity(ctx)
		if _, err := network.AddPassthroughRoute(sysCtx, &pb.AddPassthroughRouteRequest{
			ExternalPort:  int32(port), //nolint:gosec // freeClusterPort draws from parsePortRange's validated [1024,65535]
			TargetIp:      cpIP,
			TargetPort:    6443,
			Protocol:      pb.RouteProtocol_ROUTE_PROTOCOL_TCP,
			ContainerName: clustercore.CPName(c.Owner, c.Name),
		}); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s:%d", advertiseAddr, port), nil
	}
	r.unpublish = func(ctx context.Context, c *clusterstore.Cluster) error {
		port := portFromEndpoint(c.APIEndpoint)
		if port == 0 {
			return nil // never published
		}
		sysCtx := auth.ContextWithSystemIdentity(ctx)
		_, err := network.DeletePassthroughRoute(sysCtx, &pb.DeletePassthroughRouteRequest{
			ExternalPort: int32(port), //nolint:gosec // portFromEndpoint rejects values outside [1,65535]
			Protocol:     pb.RouteProtocol_ROUTE_PROTOCOL_TCP,
		})
		if err != nil && status.Code(err) == codes.NotFound {
			return nil // already gone — teardown is idempotent
		}
		return err
	}
	return nil
}

func parsePortRange(s string) (int, int, error) {
	var lo, hi int
	if _, err := fmt.Sscanf(s, "%d-%d", &lo, &hi); err != nil {
		return 0, 0, fmt.Errorf("invalid port range %q (want e.g. 36443-36542): %w", s, err)
	}
	if lo < 1024 || hi > 65535 || hi < lo {
		return 0, 0, fmt.Errorf("invalid port range %q", s)
	}
	return lo, hi, nil
}

// freeClusterPort picks the first port in [lo,hi] not already recorded
// on some cluster's endpoint.
func (r *ClusterReconciler) freeClusterPort(ctx context.Context, lo, hi int) (int, error) {
	clusters, err := r.store.List(ctx, "")
	if err != nil {
		return 0, err
	}
	used := make(map[int]bool, len(clusters))
	for _, c := range clusters {
		if p := portFromEndpoint(c.APIEndpoint); p != 0 {
			used[p] = true
		}
	}
	for p := lo; p <= hi; p++ {
		if !used[p] {
			return p, nil
		}
	}
	return 0, fmt.Errorf("cluster API port range %d-%d exhausted", lo, hi)
}

func portFromEndpoint(endpoint string) int {
	_, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0
	}
	return p
}
