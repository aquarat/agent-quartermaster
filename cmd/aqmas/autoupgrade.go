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
// env.Elevate takes root back. Outside sudo it changes nothing. strict refuses root's own
// enrolment as a fallback (a system timer is bound to one user). announce prints which
// enrolment is used.
func asInvoker(env *client.Env, getenv func(string) string, strict, announce bool) error {
	inv, rootOwn, err := client.SudoInvoker(getenv, os.Geteuid())
	if err != nil {
		return err
	}
	if rootOwn {
		if strict {
			return fmt.Errorf("the enrolment of uid %s is gone (no %s); remove this timer with `sudo aqmas autoupgrade disable`, or enrol that user again", getenv("SUDO_UID"), "~/.config/aqmas")
		}
		// The user who ran sudo is not enrolled: root's own enrolment, found from root's
		// account and not from a HOME that sudo may have kept.
		env.Paths = client.RootPaths()
	}
	if inv != nil {
		env.Paths = inv.Paths()
		if env.Elevate, err = inv.Drop(); err != nil {
			return err
		}
		env.User = inv.Name
		env.Invoker = inv
		if announce {
			fmt.Fprintf(os.Stderr, "aqmas: started with sudo: using the enrolment of %s in %s; only replacing the executable runs as root\n", inv.Name, inv.ConfigDir)
		}
	}
	return nil
}

// runAutoUpgrade is `aqmas autoupgrade enable|disable|status|run` (docs/UPDATES.md
// "Automatic fleet upgrades").
func runAutoUpgrade(ctx context.Context, env *client.Env, rest []string) int {
	usage := &client.UsageError{Msg: "usage: aqmas autoupgrade enable [--print] | disable | status | run [--verbose]"}
	if len(rest) == 0 {
		return fail(usage)
	}
	sub := rest[0]
	f, err := parseFlags(rest[1:], map[string]bool{"print": false, "verbose": false, "uid": true, "gid": true, "config-dir": true})
	if err != nil {
		return fail(err)
	}
	if len(f.pos) > 0 || f.cmd != nil {
		return fail(usage)
	}
	_, uidGiven := f.str["uid"]
	_, gidGiven := f.str["gid"]
	_, dirGiven := f.str["config-dir"]
	if f.bool["print"] && sub != "enable" || f.bool["verbose"] && sub != "run" || (uidGiven || gidGiven || dirGiven) && sub != "run" {
		return fail(usage)
	}
	getenv := os.Getenv
	strict := false
	if dirGiven && !uidGiven && !gidGiven {
		// A user timer's enrolment outside ~/.config/aqmas.
		if f.str["config-dir"] == "" {
			return fail(usage)
		}
		env.Paths.ConfigDir = f.str["config-dir"]
	} else if uidGiven || gidGiven || dirGiven {
		// The system timer's own words: the user whose enrolment it uses, as sudo named
		// them when the timer was enabled. Only root runs it.
		uid, e1 := strconv.Atoi(f.str["uid"])
		gid, e2 := strconv.Atoi(f.str["gid"])
		if e1 != nil || e2 != nil || uid <= 0 || gid < 0 || !uidGiven || !gidGiven {
			return fail(&client.UsageError{Msg: "--uid and --gid are the system timer's: both, as numbers"})
		}
		if os.Geteuid() != 0 {
			return fail(&client.UsageError{Msg: "--uid and --gid are for the system timer, which runs as root"})
		}
		getenv = func(k string) string {
			switch k {
			case "SUDO_UID":
				return strconv.Itoa(uid)
			case "SUDO_GID":
				return strconv.Itoa(gid)
			case "AQMAS_CONFIG_DIR":
				return f.str["config-dir"]
			case "SUDO_USER", "AQMAS_CACHE_DIR", "HOME":
				return ""
			}
			return os.Getenv(k)
		}
		strict = true
	}
	switch sub {
	case "enable", "disable", "status", "run":
	default:
		return fail(usage)
	}
	if err := asInvoker(env, getenv, strict, sub != "run" && !f.bool["print"]); err != nil {
		return fail(err)
	}
	switch sub {
	case "enable":
		return fail(env.AutoUpgradeEnable(ctx, f.bool["print"]))
	case "disable":
		return fail(env.AutoUpgradeDisable(ctx))
	case "status":
		return fail(env.AutoUpgradeStatus(ctx))
	}
	return fail(env.AutoUpgradeRun(ctx, f.bool["verbose"]))
}
