package messages

import (
	"encoding/json"

	"github.com/google/uuid"
)

type PlatformSecret struct {
	ID              uuid.UUID       `json:"id"`
	Name            string          `json:"name"`
	Kind            string          `json:"kind"`
	Description     *string         `json:"description"`
	Status          string          `json:"status"`
	Revision        int64           `json:"revision"`
	ActiveVersionID *uuid.UUID      `json:"active_version_id"`
	RotationPolicy  *RotationPolicy `json:"rotation_policy"`
}

type SecretRequest struct {
	Name           *string         `json:"name,omitempty"`
	Kind           *string         `json:"kind,omitempty"`
	Description    *string         `json:"description,omitempty"`
	RotationPolicy json.RawMessage `json:"rotation_policy,omitempty"`
}

type Target struct {
	ID           uuid.UUID       `json:"id"`
	Position     int             `json:"position"`
	Backend      string          `json:"backend"`
	Reference    json.RawMessage `json:"reference"`
	Provisioning *Provisioning   `json:"provisioning"`
	Verification json.RawMessage `json:"verification"`
}

type TargetRequest struct {
	Position     *int            `json:"position,omitempty"`
	Backend      string          `json:"backend,omitempty"`
	Reference    json.RawMessage `json:"reference,omitempty"`
	Provisioning json.RawMessage `json:"provisioning,omitempty"`
	Verification json.RawMessage `json:"verification,omitempty"`
}

type RotationPolicy struct {
	ID       uuid.UUID       `json:"id"`
	Revision int64           `json:"revision"`
	Kind     string          `json:"kind"`
	Spec     json.RawMessage `json:"spec"`
	Schedule *string         `json:"schedule"`
	Timezone string          `json:"timezone"`
	Status   string          `json:"status"`
	Metadata json.RawMessage `json:"metadata,omitempty"`
	Labels   json.RawMessage `json:"labels,omitempty"`
}

type Provisioning struct {
	Kind     string       `json:"kind"`
	Revision int64        `json:"revision"`
	Spec     Instructions `json:"spec"`
}

// Only notification routing aliases belong here. The template is resolved by kind.
type Instructions struct {
	Channel       string `json:"channel,omitempty"`
	Recipient     string `json:"recipient,omitempty"`
	Template      string `json:"template,omitempty"`
	ReminderHours int    `json:"reminder_hours,omitempty"`
	MaxReminders  int    `json:"max_reminders,omitempty"`
	EscalateHours int    `json:"escalate_hours,omitempty"`
	EscalateTo    string `json:"escalate_to,omitempty"`
	TimeoutHours  int    `json:"timeout_hours,omitempty"`
}
