#!/bin/sh
# uninstall.sh removes the Tilism Access host service: under systemd the 4 units of apply and sync, disabled, and under
# sysvinit cron's file and sync's init script, and on both the 2 binaries of apply and sync. It keeps /etc/tilism-access, the
# spool and the sync account, which are the host's record of what was applied and who may log in, and it touches no sshd
# configuration. Every server holds the routine CA's account and key pair from its enrol on, and while no CA runs here the
# script removes them with the CA's own uninstall, and then the CA's unit and binary. While a CA runs, it keeps all of them,
# because `tlmaccess ca uninstall SERVER` removes a CA, and a later run removes the rest. It needs root and takes no arguments.
#
# It refuses, and changes nothing, while Tilism Access's sshd drop-in is linked. Removing the service then would leave sshd
# trusting the last applied document, with no apply to revoke anything, until the policy's `expires`. Taking Tilism Access out of
# sshd is the operator's step, and it comes before this script because this script removes tlmaccess-apply. The script
# does not remove the link itself, because the rollback of tlmaccess-apply is the one code that decides which link is
# Tilism Access's.
set -eu

# This runs as root, and the caller's environment is not ours to trust: LD_PRELOAD or SYSTEMD_* would reach systemctl and
# rm. So the script starts itself once more under env -i, with a fixed PATH, the locale and a marker, and nothing else. A
# caller that sets the marker has chosen to skip that, and only that: the locale and the unset below run every time. The
# shell and env that make the switch start before it, which no script can avoid. install.sh has the same lines.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
if [ "${TLMACCESS_ENV_CLEAN-}" != 1 ]; then
	exec env -i PATH="$PATH" LC_ALL=C TLMACCESS_ENV_CLEAN=1 /bin/sh -- "$0" "$@"
fi
unset TLMACCESS_ENV_CLEAN ENV BASH_ENV CDPATH IFS TMPDIR
export LC_ALL=C
umask 022

UNIT_DIR=/etc/systemd/system
# SBIN is packaging.LinuxSbin, which a unit test holds the scripts and the ExecStart lines to
# (TestScriptsInstallWhereTheUnitsRun).
SBIN=/usr/sbin
INIT_DEST=/etc/init.d/tlmaccess-syncd
CRON_DEST=/etc/cron.d/tilism-access
CRON_PAUSED=/etc/cron.d/.tilism-access.paused
# DROPIN is the drop-in that Tilism Access links into sshd on Linux (drop_in of internal/host/platform/linux/profiles/auto.json).
DROPIN=/etc/ssh/sshd_config.d/10-tlmaccess.conf

# CA_BIN is the routine CA's binary, which install.sh places on every host, and CA_UNIT its unit, which install-units writes.
# The CA's config directory is /etc/tlmaccess-ca and its account is tlmaccess-ca, which a binary too old to answer
# --installed reads as a CA that `tlmaccess ca uninstall SERVER` removes.
CA_BIN=$SBIN/tlmaccess-ca
CA_UNIT=$UNIT_DIR/tlmaccess-ca.service
CA_ETC=/etc/tlmaccess-ca
CA_ACCOUNT=tlmaccess-ca

say() { printf 'uninstall.sh: %s\n' "$*"; }
die() {
	printf 'uninstall.sh: %s\n' "$*" >&2
	exit 1
}

# CA_NOT_INSTALLED is the exit code of `tlmaccess-ca --installed` for a machine with no CA (cahost.ExitNotInstalled, which
# TestUninstallReadsTheCAsAnswerByItsExitCode holds it to), and the code of an error is 1.
CA_NOT_INSTALLED=3

# ca_installed succeeds when a CA is installed here. The binary is the CA's own installer and uninstaller, so removing it under
# an installed CA would leave nothing to remove the CA with. The binary answers by the rule that the owner's tool uses (its
# config, which only a start leaves). Only a host that cannot ask the binary falls back to a narrower rule, the CA's
# directory or its account: the binary is missing or not executable, or it is an older one that does not know the flag (exit 2)
# or could not be run (126, 127). Any other code, 1 included, means the binary could not read the layout, which is when this
# script knows least, so it keeps the binary.
ca_installed() {
	if [ -x "$CA_BIN" ]; then
		_status=0
		"$CA_BIN" --installed || _status=$?
		case $_status in
		0) return 0 ;;
		"$CA_NOT_INSTALLED") return 1 ;;
		2 | 126 | 127) say "$CA_BIN --installed exited $_status, so this host's CA is told by $CA_ETC and the account $CA_ACCOUNT" ;;
		*)
			say "$CA_BIN --installed exited $_status, so its answer is unknown and the binary stays"
			return 0
			;;
		esac
	fi
	[ -e "$CA_ETC" ] || getent passwd "$CA_ACCOUNT" >/dev/null 2>&1
}

# ca_remove removes what a server that runs no CA holds of one: its account and its key pair, through the CA's own uninstall,
# and then the CA's unit and binary. An uninstall that fails keeps all of them, because the binary is what removes the
# account and the keys, and a later run tries again. A binary that can't run the mode (126, 127) or does not know it (2) is
# older than the pair and made none, and a host whose binary is gone has nothing left to remove them with.
ca_remove() {
	if [ -x "$CA_BIN" ]; then
		_status=0
		"$CA_BIN" --uninstall || _status=$?
		case $_status in
		0 | 2 | 126 | 127) ;;
		*)
			say "$CA_BIN --uninstall exited $_status, so the CA's account, its keys, its unit and its binary stay; run this script again"
			return 0
			;;
		esac
	fi
	rm -f -- "$CA_UNIT" "$CA_BIN"
	if [ -d /run/systemd/system ]; then
		systemctl daemon-reload
	fi
}

# systemd_remove stops and disables the units that are installed, apply's triggers first so that nothing starts apply again
# while its service is stopped, and removes their files.
systemd_remove() {
	for unit in tlmaccess-apply.path tlmaccess-apply.timer tlmaccess-syncd.service tlmaccess-apply.service; do
		if systemctl cat "$unit" >/dev/null 2>&1; then
			say "removing $unit"
			# A path unit that a flood tripped stays loaded as failed, which a removed file does not end. An inactive unit is
			# unloaded once it is stopped, and reset-failed refuses a unit that is not loaded, so this goes first.
			if systemctl is-failed --quiet "$unit"; then
				systemctl reset-failed "$unit"
			fi
			systemctl stop "$unit"
			systemctl disable "$unit"
		fi
	done

	rm -f -- "$UNIT_DIR/tlmaccess-apply.path" "$UNIT_DIR/tlmaccess-apply.timer" "$UNIT_DIR/tlmaccess-apply.service" "$UNIT_DIR/tlmaccess-syncd.service"
	systemctl daemon-reload
}

# sysvinit_remove removes cron's file first, so that cron starts no more runs of apply, then stops sync and removes its init
# script and the links that start it at boot. A host that no init script was installed on has nothing to stop.
sysvinit_remove() {
	say "removing $CRON_DEST"
	rm -f -- "$CRON_DEST" "$CRON_PAUSED"
	if [ -x "$INIT_DEST" ]; then
		say "stopping tlmaccess-syncd"
		"$INIT_DEST" stop
	fi
	if [ -e "$INIT_DEST" ]; then
		command -v update-rc.d >/dev/null 2>&1 || die "update-rc.d is not installed, and it removes the links that start sync at boot"
		say "removing $INIT_DEST"
		update-rc.d -f tlmaccess-syncd remove
		rm -f -- "$INIT_DEST"
	fi
}

[ "$#" -eq 0 ] || die "it takes no arguments"
[ "$(id -u)" -eq 0 ] || die "run it as root"
[ "$(uname -s)" = Linux ] || die "it removes from Linux only"

# Any link there stops the removal, even one that is not Tilism Access's: a refusal costs the operator one command, and a link
# missed costs a host that trusts a removed service. packaging/freebsd/+PRE_DEINSTALL does the same, with the same note.
if [ -L "$DROPIN" ]; then
	printf 'Tilism Access: %s still links Tilism Access into sshd, so the service is not removed.\n' "$DROPIN" >&2
	echo "Tilism Access: run 'tlmaccess host remove', or 'sudo tlmaccess-apply rollback' on this host, then remove the package again." >&2
	exit 1
fi

# systemd is told by its runtime directory, as install.sh does. Any other host is taken for sysvinit, since the files that
# it removes are named and a host without them has nothing there to remove.
if [ -d /run/systemd/system ]; then
	systemd_remove
else
	sysvinit_remove
fi
rm -f -- "$SBIN/tlmaccess-apply" "$SBIN/tlmaccess-syncd"
if ca_installed; then
	say "kept $CA_BIN, its unit, its account and its keys, because a routine CA runs on this host; 'tlmaccess ca uninstall SERVER' removes the CA, and a later run of this script removes the rest"
else
	ca_remove
fi

say "removed what ran the service and its binaries, and kept /etc/tilism-access, /var/lib/tilism-access and the tilism-access account"
