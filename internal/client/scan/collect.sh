# The read-only collector of `tlmaccess scan` and `tlmaccess inventory`. It is POSIX sh and runs over the owner's own ssh, read
# whole from standard input before it starts, so nothing is written to the host's disk. script.go prepends the line that
# sets PATH and puts literal words in place of each placeholder that it names: the root-run paths of every platform and
# the 1 awk program. check.go holds it to a small grammar, and check_test.go runs it against shims.
#
# Reading is best effort: a step that fails must not stop the others, and a section that is missing or empty is what the
# report calls unreadable. So there is no `set -e`. The output is "=== kind" heads, each followed by the bytes of its
# section as od's hex, and only those 2 write to standard output (check.go enforces it). A section of more than 1 value
# ends each but the last with a NUL, which no name, path or line of a file name can hold. So nothing that a host supplies
# can end a section, forge one or move a field, and parse.go decodes them.

LC_ALL=C
export LC_ALL

# The uid that the collector runs as and the platform it runs on, which decide how an account's key file is opened (see below).
ME=$(id -u 2>/dev/null)
OS=$(uname -s 2>/dev/null)

printf '=== meta hostname\n'
hostname 2>/dev/null | od -An -v -tx1
printf '=== meta user\n'
id -un 2>/dev/null | od -An -v -tx1
printf '=== meta uid\n'
printf '%s\n' "$ME" | od -An -v -tx1
printf '=== meta kernel\n'
uname -sr 2>/dev/null | od -An -v -tx1
printf '=== meta ssh_version\n'
ssh -V 2>&1 | head -n 1 | od -An -v -tx1
printf '=== os-release\n'
cat -- /etc/os-release 2>/dev/null | head -c 8000 | od -An -v -tx1

# The accounts that are read: every account of the passwd database, whatever its uid and its shell. A service account can
# run a real shell (a forge's `git` runs git-shell), a directory service hands out uids of 60000 and up, an empty shell is
# /bin/sh to login, and sshd lets a nologin account forward ports with a key. The only filter is that the uid is a plain 0 or
# has no leading zero, which is the form that the string match below and FreeBSD's strtoul read alike. This is the 1 place
# that decides which accounts are read, and parse.go takes every line of the passwd section as an account.
PASSWD=$({ getent passwd || cat -- /etc/passwd; } 2>/dev/null | grep -E '^[^:]*:[^:]*:(0|[1-9][0-9]*):' | head -n 5000)
printf '=== passwd\n'
printf '%s\n' "$PASSWD" | od -An -v -tx1

# For each account: its groups and its sshd settings, then each authorized_keys file that sshd names for it. The home is
# the last field that read sets, so it keeps its spaces. A path that sshd gives relative is under the home, %h and a last
# /%u are expanded, and a path with any other token is sent as a pattern that was not read.
#
# The account owns these files, and opening a path is itself an effect: a link to /dev/watchdog that a root open arms, or to
# a FIFO or /proc/kmsg that the open waits on. A file is looked at only when nothing on its path below the home is a link
# and it is a regular file, which keeps a link out of the report. That test cannot make a root open safe, since the account
# can swap a link in between the test and the open. So a scan as root opens another account's file as that account, under
# a time limit, with the 1 tool that uname -s names for the platform: setpriv on Linux and chroot -u on FreeBSD, which must
# be given -G, since it drops root's supplementary groups (operator, wheel) only then. The account is passed as its uid,
# because chroot takes a name of digits as a uid, so that an account named 0 would be root. There is no second tool to try:
# BusyBox chroot reads -u as the new root directory and would run the account's name as a program. When the tool of the
# platform cannot read the file, or the platform is any other, it is sent as not read, and never read as root. A scan as any
# other user reads directly, since it has no rights beyond the reader's own. An account with uid 0 is root, so setpriv and
# chroot would drop nothing for it. Its file is read as root only when it stands directly in the .ssh of /root or of /, and
# both that home and its .ssh are owned by uid 0 with no group or other write bit (and are not links), so that only root can
# swap a link in. Any other path of a uid 0 account is sent as not read (authroot): a home elsewhere, an absolute path
# outside the home, a file below a subdirectory of .ssh, and anything else that the check does not cover. The same goes for
# an account whose uid or gid has 10 digits or more, which no tool is run with. A path that fails a test is sent as a link
# or as not read, and a path that is there but cannot be reached is not read either, since "no keys" must only mean that
# the file is not there. TestCollectorReadsAUIDZeroAccountsKeysOnlyDirectlyInARootOnlySSHDirectory holds all of this.
printf '%s\n' "$PASSWD" | cut -d : -f 1,3,4,6 | tr ':' ' ' | head -n 5000 | while read -r u uid gid home; do
  [ -n "$u" ] || continue
  # drop says how this account's files are opened: "yes" as the account, "no" never (but see rootssh), and empty directly.
  # A string match decides it, while FreeBSD's chroot parses -u with strtoul and would read 00 or 0x0 as root. The passwd
  # grep above admits only a plain 0 or a uid with no leading zero, so the 2 agree. A uid of 10 digits or more is never
  # dropped to: 4294967295 is (uid_t)-1, which setresuid leaves unchanged, so setpriv would stay root, and 4294967296 may
  # wrap to 0 in strtoul. rootssh is the home of a uid 0 account whose .ssh only root can write, and empty for any other.
  # Only root can write a directory that is owned by uid 0 and has no group or other write bit, and a link shows mode 777
  # to this stat, which is not that.
  drop=yes
  rootssh=
  case "$uid" in
    0)
      drop=no
      case "$home" in
        /root | /)
          rootssh="$home"
          sshdir="${home%/}/.ssh"
          for level in home ssh; do
            case "$level" in home) f="$home" ;; *) f="$sshdir" ;; esac
            mode=$(stat -c '%a|%u|%g|%n' -- "$f" 2>/dev/null || stat -f '%Lp|%u|%g|%N' -- "$f" 2>/dev/null)
            case "$mode" in [0-7][0145][0145]'|0|'* | [0-7][0-7][0145][0145]'|0|'*) ;; *) rootssh= ;; esac
          done
          ;;
      esac
      ;;
    [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]*) drop=no ;;
  esac
  # The gid has the same wrap: setpriv --regid 4294967295 would keep root's gid under the account's uid.
  case "$gid" in
    [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]*) drop=no ;;
  esac
  # A scan as another user has no rights beyond its own, so it reads directly whatever the account.
  case "$ME" in [1-9]*) drop= ;; esac
  spec="user=$u,host=localhost,addr=127.0.0.1"
  printf '=== account\n'
  { printf '%s\0' "$u"; id -nG -- "$u"; printf '\0'; id -G -- "$u"; printf '\0'; sshd -T -C "$spec" 2>&1 | grep -Ei '^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|usepam|authorizedkeysfile|authorizedkeyscommand|authorizedkeyscommanduser|authorizedprincipalsfile|authorizedprincipalscommand|trustedusercakeys|revokedkeys|hostcertificate|hostkey|allowusers|denyusers|allowgroups|denygroups|permitemptypasswords|permituserenvironment|x11forwarding|allowtcpforwarding|allowagentforwarding|gatewayports|permittunnel|maxauthtries|logingracetime|authenticationmethods|strictmodes|error)'; } 2>/dev/null | od -An -v -tx1
  # sshd -T fails without root, which cannot read the host keys, and then sshd's default stands.
  { sshd -T -C "$spec" 2>/dev/null | grep '^authorizedkeysfile '; printf 'authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n'; } | head -n 1 | tr ' ' '\n' | head -n 10 | while read -r p; do
    case "$p" in authorizedkeysfile | none) continue ;; esac
    # The links are looked for below base, which is the home for a path under it and / for any other, in rel.
    case "$p" in
      %h/*) base="$home"; rel="${p#%h/}" ;;
      /*) base=; rel="${p#/}" ;;
      *) base="$home"; rel="$p" ;;
    esac
    case "$p" in %h/*) p="$home/${p#%h/}" ;; esac
    case "$p" in /*/%u) p="${p%/%u}/$u" ;; esac
    case "$p" in
      *%*)
        printf '=== authpattern\n'
        printf '%s\0%s' "$u" "$p" | od -An -v -tx1
        continue
        ;;
      /*) ;;
      *) p="$home/$p" ;;
    esac
    # Every level of rel down to the 8th is tested at a fixed name, and a deeper path counts as a link, so that the walk has
    # a fixed length and a path that it cannot test is never read. The slash that ends each line is there because cut prints
    # a line that has no delimiter whole, whatever field it is asked for.
    #
    # These tests, and the stat of a path that fails them, have no time limit of their own, since check.go's grammar has no
    # timeout before `[` or stat. A home on a hung NFS or an allow_other FUSE mount can leave this process stuck on the host.
    # The bound is the reader's deadline, which ends the ssh and reports the host as not read (run.go, Reader.Read, held by
    # TestReadGivesUpOnAHostThatNeverAnswers). A hang cannot forge a finding.
    link=
    for level in 1-1 1-2 1-3 1-4 1-5 1-6 1-7 1-8; do
      part=$(printf '%s/\n' "$rel" | cut -d / -f "$level")
      where="$base/$part"
      [ -L "$where" ] && link=yes
    done
    part=$(printf '%s/\n' "$rel" | cut -d / -f 9-)
    [ -n "$part" ] && link=yes
    # The file itself is tested once more, since the name that %u gives is not the one that rel has.
    [ -L "$p" ] && link=yes
    if [ -n "$link" ]; then
      printf '=== authlink\n'
      printf '%s\0%s' "$u" "$p" | od -An -v -tx1
    elif [ -f "$p" ]; then
      # The way that it is opened, which is direct, by cat, only when no drop is wanted. When one is, it is the tool of the
      # platform, kept only when its open as the account succeeds on a first try that is thrown away. No tool is kept on
      # another platform, when the tool is not installed, or when the account cannot read the file. An account whose drop
      # is "no" has no way to open its file, except a uid 0 account's file directly in a .ssh that rootssh vouches for, and
      # neither tool is ever run with uid 0 or with a uid or gid of 10 digits or more. The patterns hold /root and /
      # literally, and a name with a slash in it is not directly in .ssh. For /, a path is spelled // when it is built from
      # the home.
      #
      # A read that timeout kills prints nothing, so the marker below is the only sign that the text is cut. It starts with
      # `cat: `, which parse.go reads as the reader's own refusal, and a file that holds the same text can only make itself
      # read as not read.
      tool=
      case "$drop" in
        '') tool=direct ;;
        yes)
          case "$OS" in
            Linux) timeout 5 setpriv --reuid "$uid" --regid "$gid" --clear-groups -- cat -- "$p" >/dev/null 2>&1 && tool=setpriv ;;
            FreeBSD) timeout 5 chroot -u "$uid" -g "$gid" -G "$gid" / cat -- "$p" >/dev/null 2>&1 && tool=chroot ;;
          esac
          ;;
        no)
          case "$rootssh" in
            /root) case "$p" in /root/.ssh/*/*) ;; /root/.ssh/*) tool=direct ;; esac ;;
            /) case "$p" in /.ssh/*/* | //.ssh/*/*) ;; /.ssh/* | //.ssh/*) tool=direct ;; esac ;;
          esac
          ;;
      esac
      if [ -z "$tool" ] && [ "$drop" = no ]; then
        printf '=== authroot\n'
        printf '%s\0%s' "$u" "$p" | od -An -v -tx1
      elif [ -z "$tool" ]; then
        printf '=== authdrop\n'
        printf '%s\0%s' "$u" "$p" | od -An -v -tx1
      else
        printf '=== authfile\n'
        { printf '%s\0%s\0' "$u" "$p"; [ -s "$p" ] && case "$tool" in
          setpriv) timeout 5 setpriv --reuid "$uid" --regid "$gid" --clear-groups -- cat -- "$p" 2>&1 || printf '\n%s\n' 'cat: the read did not finish within its time limit' ;;
          chroot) timeout 5 chroot -u "$uid" -g "$gid" -G "$gid" / cat -- "$p" 2>&1 || printf '\n%s\n' 'cat: the read did not finish within its time limit' ;;
          direct) cat -- "$p" 2>&1 ;;
        esac | head -c @AUTHFILE_CAP@; } | od -An -v -tx1
      fi
    else
      why=$(stat -- "$p" 2>&1 >/dev/null)
      case "$why" in *': No such file or directory') continue ;; esac
      printf '=== authunread\n'
      printf '%s\0%s' "$u" "$p" | od -An -v -tx1
    fi
  done
done

# The files that sshd trusts as certificate authorities or revocation lists.
sshd -T 2>/dev/null | grep -Ei '^(trustedusercakeys|revokedkeys) ' | cut -d ' ' -f 2 | sort -u | head -n 20 | while read -r p; do
  [ "$p" = none ] && continue
  printf '=== cafile\n'
  { printf '%s\0' "$p"; cat -- "$p" 2>&1 | head -c 20000; } | od -An -v -tx1
done

# The sshd configuration without comments and blank lines, and the sudoers and doas files whole, since which `#` line is a
# comment is sudoers' to say (`#1000` is a rule for uid 1000, and `#include` a directive), and parse.go decides it. A file
# that cannot be read is absent from the sshd section, and is the reader's own error in the sudoers one, where it says that
# sudoers could not be read.
{ printf '%s\n' /etc/ssh/sshd_config /usr/local/etc/ssh/sshd_config; find /etc/ssh/sshd_config.d /usr/local/etc/ssh/sshd_config.d -maxdepth 1 '(' -type f -o -type l ')' 2>/dev/null; } | head -n 200 | while read -r f; do
  stat -- "$f" >/dev/null 2>&1 || continue
  printf '=== sshd-config\n'
  { printf '%s\0' "$f"; cat -- "$f" 2>/dev/null | grep -Ev '^[[:space:]]*(#|$)' | head -c 200000; } | od -An -v -tx1
done
{ printf '%s\n' /etc/sudoers /usr/local/etc/sudoers @DOAS_FILES@; find @SUDOERS_DIRS@ -maxdepth 1 '(' -type f -o -type l ')' 2>/dev/null; } | head -n 200 | while read -r f; do
  stat -- "$f" >/dev/null 2>&1 || continue
  printf '=== sudoers\n'
  { printf '%s\0' "$f"; cat -- "$f" 2>&1 | head -c 200000; } | od -An -v -tx1
done

# Whether each account has a password: the first character of the hash field, which is ! or * when it is locked, nothing
# when it is empty, and anything else when it is set. The rest of the hash never leaves the host.
printf '=== shadow\n'
getent shadow 2>/dev/null | cut -d : -f 1,2 | grep -o -E '^[^:]*:.?' | od -An -v -tx1

find /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d /etc/polkit-1/localauthority /var/lib/polkit-1/localauthority '(' -type f -o -type l ')' 2>/dev/null | head -n 80 | while read -r f; do
  printf '=== polkit\n'
  { printf '%s\0' "$f"; cat -- "$f" 2>/dev/null | grep -Ev '^[[:space:]]*(//|$)' | head -c 6000; } | od -An -v -tx1
done

# Each name ends with a NUL, so a name with a newline in it stays 1 name. A section that is cut at its size here is read as
# cut by parse.go, which holds the same size (script.go, sectionCaps), because a user can pad such a list to push real
# entries out of it. The walk stays on the root filesystem (-xdev), because find cannot be given a list of mount points
# without an expansion as its operand, which check.go refuses: the mounts section says what it did not enter. A btrfs
# subvolume that is not mounted is in neither.
printf '=== setuid\n'
find / -xdev '(' -path /proc -o -path /sys ')' -prune -o -type f -perm -4000 -print0 2>/dev/null | head -c @SETUID_CAP@ | od -An -v -tx1

printf '=== caps\n'
getcap -r /usr /bin /sbin /opt /usr/local 2>/dev/null | head -n @CAPS_CAP@ | od -An -v -tx1
printf '=== listening\n'
{ ss -H -lntup || netstat -lntup; } 2>/dev/null | head -n @LISTENING_CAP@ | od -An -v -tx1
printf '=== procs\n'
ps -eo comm= 2>/dev/null | sort -u | head -n @PROCS_CAP@ | od -An -v -tx1
printf '=== services\n'
systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | head -n 300 | od -An -v -tx1

# Tailscale SSH lets the tailnet's policy log people in without a key on this host. The opening brace says that the prefs
# were read, so a section without it means they could not be.
if tailscale version >/dev/null 2>&1; then
  printf '=== tailscale\n'
  tailscale debug prefs 2>/dev/null | grep -E '^[{]|"RunSSH"' | od -An -v -tx1
fi

# What root runs: the service units and their drop-ins, the cron files and the scripts, found in the places that
# platform.RootSources names. A unit, drop-in or cron file is sent with its real path and its text, and a script with its
# real path only. A link counts as a file in every directory that a root daemon reads files from (this block, sshd_config.d,
# sudoers.d and polkit's directories), since run-parts, rc, sshd, sudo and polkit follow it. Sending a link that a daemon
# would skip only over-reports.
UNITS=$(find @UNIT_DIRS@ -maxdepth 1 -name '*.service' 2>/dev/null | head -n 2000)
DROPINS=$(find @DROPIN_DIRS@ -maxdepth 2 -path '*.d/*.conf' 2>/dev/null | head -n 2000)
CRONS=$(find @CRON_PATHS@ -maxdepth 1 '(' -type f -o -type l ')' 2>/dev/null | head -n 500)
SCRIPTS=$(find @SCRIPT_DIRS@ -maxdepth 1 '(' -type f -o -type l ')' 2>/dev/null | head -n 2000)
printf '%s\n' "$UNITS" | head -n 2000 | while read -r f; do
  printf '=== rootrun unit\n'
  { printf '%s\0' "$f"; readlink -f -- "$f"; printf '\0'; cat -- "$f" | head -c 8000; } 2>/dev/null | od -An -v -tx1
done
printf '%s\n' "$DROPINS" | head -n 2000 | while read -r f; do
  printf '=== rootrun dropin\n'
  { printf '%s\0' "$f"; readlink -f -- "$f"; printf '\0'; cat -- "$f" | head -c 4000; } 2>/dev/null | od -An -v -tx1
done
printf '%s\n' "$CRONS" | head -n 500 | while read -r f; do
  printf '=== rootrun cron\n'
  { printf '%s\0' "$f"; readlink -f -- "$f"; printf '\0'; cat -- "$f" | head -c 8000; } 2>/dev/null | od -An -v -tx1
done
printf '%s\n' "$SCRIPTS" | head -n 2000 | while read -r f; do
  printf '=== rootrun script\n'
  { printf '%s\0' "$f"; readlink -f -- "$f"; printf '\0'; } 2>/dev/null | od -An -v -tx1
done

# The mode and owner of every file that root runs, of its real path, of each path that its text names, of the sockets, and
# of every directory above them up to the 15th level: the facts for whether an account can replace what root runs. cut
# takes each level, so a path of any shape, with no slash too, ends in a fixed number of steps. A line is mode|uid|gid|path.
# Every candidate goes through the 1 readlink loop, so that a path that a link stands for is stat'ed with its target, which is
# what root runs.
CANDS=$({ printf '%s\n' "$SCRIPTS" @SOCKETS@; printf '%s\n' "$UNITS" "$DROPINS" "$CRONS" | head -n 4500 | while read -r f; do
  printf '%s\n' "$f"
  cat -- "$f" | head -c 8000 | grep -o '/[A-Za-z0-9_./+-]*'
done; } 2>/dev/null | sort -u | head -n 4000 | while read -r f; do
  printf '%s\n' "$f"
  readlink -f -- "$f" 2>/dev/null
done | sort -u | head -n 4000)
printf '=== rootrun-stat\n'
{ printf '/\n%s\n' "$CANDS"; for f in 1-2 1-3 1-4 1-5 1-6 1-7 1-8 1-9 1-10 1-11 1-12 1-13 1-14 1-15 1-16; do printf '%s\n' "$CANDS" | cut -d / -f "$f"; done; } | sort -u | head -n 4000 | while read -r p; do
  stat -c '%a|%u|%g|%n' -- "$p" 2>/dev/null || stat -f '%Lp|%u|%g|%N' -- "$p" 2>/dev/null
done | od -An -v -tx1

# Successful ssh logins, from the journal and the log files: per user, method, key fingerprint and CA fingerprint the
# last one, and the oldest line of each log. Only times, names and fingerprints leave the host (script.go, loginDigest). An
# account can make the digest longer by logging in with many keys, so a digest that passes its size is cut and parse.go
# marks it (script.go, sectionCaps).
#
# The journal is read by the match that the host's own reader uses (sshdlog.Match), which is sshd's lines by the uid, the
# transport and the file that journald stamps itself. A log file is under its own head, because any account can write to
# syslog, so parse.go reads its lines as claims and never as proof.
printf '=== authlog\n'
journalctl --no-pager -o short-iso -q @JOURNAL_MATCH@ 2>/dev/null | awk '@LOGIN_DIGEST@' | head -n @AUTHLOG_CAP@ | od -An -v -tx1
for f in /var/log/auth.log.1 /var/log/auth.log /var/log/secure.1 /var/log/secure; do
  stat -- "$f" >/dev/null 2>&1 || continue
  printf '=== authlog-file\n'
  cat -- "$f" 2>/dev/null | awk '@LOGIN_DIGEST@' | head -n @AUTHLOG_FILE_CAP@ | od -An -v -tx1
done

# The mounted filesystems, which the setuid walk above does not enter unless they are the root's (-xdev), so that the report
# can say where setuid files may be unseen. Only a user's own mounts can pad it (a FUSE mount), so it is cut at its size.
# FreeBSD's `mount -p` prints the same first 4 fields as /proc/self/mounts.
printf '=== mounts\n'
{ cat -- /proc/self/mounts || mount -p; } 2>/dev/null | head -n @MOUNTS_CAP@ | od -An -v -tx1

printf '=== end\n'
