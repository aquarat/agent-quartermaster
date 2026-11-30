// Package bastion carries the root-owned files the maintenance runner installs itself, so
// they always match the release that is running.
package bastion

import _ "embed"

//go:embed aqmas-lock-alert.py
var LockAlertScript []byte

//go:embed aqmas-lock-alert.service
var LockAlertUnit []byte

//go:embed aqmas-maint.service
var MaintUnit []byte

//go:embed aqmas-maint.path
var MaintPath []byte

// VetUnit is the LLM vetting service's unit; "Set up LLM vetting" installs it with the
// credential lines (and, if needed, the group) the chosen settings call for.
//
//go:embed aqmas-vet.service
var VetUnit []byte

// VetSocket and VetOperatorSocket are its socket units (socket activation): the broker's socket
// root:aqmas 0660 and the operator commands' socket.
//
//go:embed aqmas-vet.socket
var VetSocket []byte

//go:embed aqmas-vet-operator.socket
var VetOperatorSocket []byte
