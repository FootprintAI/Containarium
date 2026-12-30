package server

import (
	"log"

	"github.com/footprintai/containarium/pkg/core/container"
)

// syncBoxAccess backfills the box-exec records of existing accounts
// (best-effort: a failure is logged and SSH for the affected login is refused).
func (s *ContainerServer) syncBoxAccess() {
	instances, err := s.manager.List()
	if err != nil {
		log.Printf("[box-access] backfill skipped: list instances: %v", err)
		return
	}
	names := make([]string, 0, len(instances))
	for _, i := range instances {
		names = append(names, i.Name)
	}
	var collaborators map[string]string
	if cm := s.loadCollaboratorManager(); cm != nil {
		if collaborators, err = cm.AccountBoxes(); err != nil {
			log.Printf("[box-access] collaborator accounts not recorded: %v", err)
		}
	} else {
		log.Printf("[box-access] collaborator accounts not recorded: collaborator store unavailable")
	}
	container.SyncBoxAccess(names, collaborators)
}
