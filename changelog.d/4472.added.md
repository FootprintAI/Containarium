- **Workspace file records say when file identity is not covered** (#4377,
  #4385). The daemon runs the file policy's identity check on each mount a
  box's workspace records come through. On a mount where it fails (an overlay
  whose layers are on different file systems, a btrfs subvolume), records are
  marked `NOT_COVERED` and are kept apart by path, `security workspace-watch
  get` prints `file identity not covered`, and `audit trace` counts those
  records on the file line of its coverage.
