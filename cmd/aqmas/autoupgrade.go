package main

import (
	"context"
	"fmt"
	"os"
	"strconv"

	"github.com/aquarat/agent-quartermaster/internal/client"
)

// asInvoker makes a root run of a command use the enrolment of the user who ran sudo, as
// `sudo aqmas upgrade` does (internal/client/sudo.go): everything runs as that user until
// env.Elevate takes root back. Outside sudo it changes nothing. announce prints which
// enrolment is used.
func asInvoker(env *client.Env, announce bool) error {
	inv, rootOwn, err := client.SudoInvoker(os.Getenv, os.Geteuid())
	if err != nil {
		return err
	}
	if rootOwn {
		// The user who ran sudo is not enrolled: root's own enrolment, found from root's
		// account and not from a HOME that sudo may have kept.
		env.Paths = client.RootPaths()
	}
	if inv != nil {
		return dropTo(env, inv, announce)
	}
	return nil
}

func dropTo(env *client.Env, inv *client.Invoker, announce bool) error {
	var err error
	env.Paths = inv.Paths()
	if env.Elevate, err = inv.Drop(); err != nil {
		return err
	}
	env.User = inv.Name
	env.Invoker = inv
	if announce {
		fmt.Fprintf(os.Stderr, "aqmas: started with sudo: using the enrolment of %s in %s; only replacing the executable runs as root\n", inv.Name, inv.ConfigDir)
	}
	return nil
}

// runAutoUpgrade is `aqmas autoupgrade enable|disable|status|run` (docs/UPDATES.md
// "Automatic fleet upgrades").
func runAutoUpgrade(ctx context.Context, env *client.Env, rest []string) int {
	usage := &client.UsageError{Msg: "usage: aqmas autoupgrade enable [--print] [--yes] | disable | status | run [--verbose]"}
	if len(rest) == 0 {
		return fail(usage)
	}
	sub := rest[0]
	f, err := parseFlags(rest[1:], map[string]bool{"print": false, "yes": false, "verbose": false, "uid": true, "gid": true, "config-dir": true, "server": true, "ca-pin": true})
	if err != nil {
		return fail(err)
	}
	if len(f.pos) > 0 || f.cmd != nil {
		return fail(usage)
	}
	given := func(k string) bool { _, ok := f.str[k]; return ok }
	timer := given("uid") || given("gid") || given("server") || given("ca-pin")
	if (f.bool["print"] || f.bool["yes"]) && sub != "enable" || f.bool["verbose"] && sub != "run" || (timer || given("config-dir")) && sub != "run" {
		return fail(usage)
	}
	switch sub {
	case "enable", "status":
		if err := asInvoker(env, !f.bool["print"]); err != nil {
			return fail(err)
		}
	case "disable":
		// Removing a timer needs no enrolment: nobody's is resolved.
		return fail(env.AutoUpgradeDisable(ctx))
	case "run":
		if err := runIdentity(env, f); err != nil {
			return fail(err)
		}
		return fail(env.AutoUpgradeRun(ctx, f.bool["verbose"]))
	default:
		return fail(usage)
	}
	if sub == "enable" {
		return fail(env.AutoUpgradeEnable(ctx, f.bool["print"], f.bool["yes"]))
	}
	return fail(env.AutoUpgradeStatus(ctx))
}

// runIdentity sets up whose enrolment `autoupgrade run` uses.
//
//   - The system timer of a user's enrolment: --uid, --gid, --config-dir, --server and
//     --ca-pin, all written by root at enable time. Root only; the user named and nothing from
//     the environment; trust only in the pinned bastion (client.TimerPin).
//   - A timer with only --config-dir: that enrolment directory (a user timer, or root's own).
//   - Neither: as `sudo aqmas upgrade` (by hand).
func runIdentity(env *client.Env, f *flags) error {
	given := func(k string) bool { _, ok := f.str[k]; return ok }
	switch {
	case given("uid") || given("gid") || given("server") || given("ca-pin"):
		for _, k := range []string{"uid", "gid", "config-dir", "server", "ca-pin"} {
			if !given(k) {
				return &client.UsageError{Msg: "the system timer runs with --uid, --gid, --config-dir, --server and --ca-pin, all of them (re-run sudo aqmas autoupgrade enable)"}
			}
		}
		uid, e1 := strconv.Atoi(f.str["uid"])
		gid, e2 := strconv.Atoi(f.str["gid"])
		if e1 != nil || e2 != nil {
			return &client.UsageError{Msg: "--uid and --gid are numbers"}
		}
		if os.Geteuid() != 0 {
			return &client.UsageError{Msg: "--uid and --gid are for the system timer, which runs as root"}
		}
		pin, err := client.ParseTimerPin(f.str["server"], f.str["ca-pin"])
		if err != nil {
			return &client.UsageError{Msg: err.Error()}
		}
		inv, err := client.TimerInvoker(uid, gid, f.str["config-dir"], os.Geteuid())
		if err != nil {
			return err
		}
		env.Pinned = pin
		return dropTo(env, inv, false)
	case given("config-dir"):
		if f.str["config-dir"] == "" {
			return &client.UsageError{Msg: "--config-dir is empty"}
		}
		env.Paths.ConfigDir = f.str["config-dir"]
		return nil
	}
	return asInvoker(env, false)
}
