#!/usr/bin/dash
# The stand-in for every command that the fake host's PATH holds. It logs its own name and arguments to $SHIM_LOG as 1
# record, the fields apart by 0x1e and the record ended by 0x1d, in 1 write so that the commands of a pipeline do not
# interleave. Then it answers from the fixture tree in $SHIM_FIX: files/ holds the host's files by their path, and out/
# holds what a command prints.
#
# Each shim takes only the argument shapes that the collector is meant to use. Any other shape is what a real tool would
# fail on (an option it does not have, an operand that is not there), so the shim writes it to $SHIM_LOG.refused, says so
# on stderr and exits 2. A name that has no shim prints nothing and fails with 127, as a command that is not installed does.
name=${0##*/}
rec=$name
for a in "$@"; do rec="$rec$(printf '\036')$a"; done
printf '%s\035' "$rec" >>"$SHIM_LOG"

bad() {
  echo "shim refused: $name $*" >>"$SHIM_LOG.refused"
  echo "$name: invalid arguments" >&2
  exit 2
}
out() { /usr/bin/cat "$SHIM_FIX/out/$1" 2>/dev/null; }
# The finds that list what a root daemon reads from a directory run the real find over the tree under files/, so that a test
# of one tests the expression that the collector gives it and not a list. Each path is moved under files/, and find's own
# output is moved back.
real_find() {
  for a in "$@"; do
    case $a in
      /*) set -- "$@" "$SHIM_FIX/files$a" ;;
      *) set -- "$@" "$a" ;;
    esac
    shift
  done
  /usr/bin/find "$@" 2>/dev/null | /usr/bin/sed "s|^$SHIM_FIX/files||"
}
# The read that setpriv and chroot -u give to cat once they have become the account. It is not a shim of cat of its own, so
# the log holds a `cat` only for a command that the collector ran itself, as the user that runs it. A host with
# times-out-after-probe lets the first read of a scan (the probe) pass, and cuts every later one after 1 line, with the exit
# status that timeout gives to a command that it killed.
as_account() {
  if [ -e "$SHIM_FIX/times-out-after-probe" ]; then
    echo >>"$SHIM_LOG.reads"
    if [ "$(/usr/bin/wc -l <"$SHIM_LOG.reads")" -gt 1 ]; then
      /usr/bin/head -n 1 "$SHIM_FIX/files/$1"
      exit 124
    fi
  fi
  [ -f "$SHIM_FIX/files/$1" ] && exec /usr/bin/cat "$SHIM_FIX/files/$1"
  echo "cat: $1: No such file or directory" >&2
  exit 1
}

# A command that is listed under missing/ is one that the host does not have, as with an absent tool.
[ -e "$SHIM_FIX/missing/$name" ] && exit 127

case $name in
  grep | awk | tr | sort | head | od | cut) exec "/usr/bin/$name" "$@" ;;
  cat) [ "$1" = -- ] && [ $# = 2 ] || bad "$@"
    [ -f "$SHIM_FIX/files/$2" ] && exec /usr/bin/cat "$SHIM_FIX/files/$2"
    echo "cat: $2: No such file or directory" >&2
    exit 1 ;;
  # timeout runs the command that follows its limit by the name, which is the shim of that command, like the real one does
  # and with 127 when the host has none.
  timeout) [ $# -ge 2 ] && [ "$1" = 5 ] || bad "$@"
    shift
    exec "$@" ;;
  setpriv) [ $# = 9 ] && [ "$1" = --reuid ] && [ "$3" = --regid ] && [ "$5" = --clear-groups ] && [ "$6" = -- ] && [ "$7" = cat ] &&
      [ "$8" = -- ] || bad "$@"
    as_account "$9" ;;
  chroot) [ $# = 10 ] && [ "$1" = -u ] && [ "$3" = -g ] && [ "$5" = -G ] && [ "$7" = / ] && [ "$8" = cat ] && [ "$9" = -- ] || bad "$@"
    as_account "${10}" ;;
  stat) case $1 in
      -c) [ $# = 4 ] && [ "$2" = '%a|%u|%g|%n' ] && [ "$3" = -- ] || bad "$@"
        if [ -f "$SHIM_FIX/stat$4" ]; then /usr/bin/cat "$SHIM_FIX/stat$4"; else echo "755|0|0|$4"; fi ;;
      --) [ $# = 2 ] || bad "$@"
        [ -e "$SHIM_FIX/denied/$2" ] && { echo "stat: cannot statx '$2': Permission denied" >&2; exit 1; }
        [ -e "$SHIM_FIX/files/$2" ] || { echo "stat: cannot statx '$2': No such file or directory" >&2; exit 1; } ;;
      *) bad "$@" ;;
    esac ;;
  # `[` is a builtin of the shell, so the test runs it through an alias to this shim, which answers -f, -s and -L from the
  # fixture tree like stat does: a path that is denied, and anything that is not a regular file, is false for -f. A link of
  # the tree is a real link, which -f and -s follow and -L does not.
  '[') if [ $# = 3 ] && [ "$3" = ] ]; then
      case $1 in
        -f) [ -f "$SHIM_FIX/files/$2" ] && [ ! -e "$SHIM_FIX/denied/$2" ]
          exit ;;
        -s | -L) [ "$1" "$SHIM_FIX/files/$2" ]
          exit ;;
      esac
    fi
    exec /usr/bin/\[ "$@" ;;
  # A link of the tree is followed as the real readlink -f does, and the tree's prefix is taken off the answer. A path that is
  # not in the tree, or that is not absolute, is its own answer.
  readlink) [ "$1" = -f ] && [ "$2" = -- ] && [ $# = 3 ] || bad "$@"
    case $3 in
      /*) base=$(/usr/bin/readlink -f "$SHIM_FIX")/files
        if real=$(/usr/bin/readlink -f -- "$SHIM_FIX/files$3") && [ -n "$real" ]; then
          real=${real#"$base"}
          echo "${real:-/}"
          exit
        fi ;;
    esac
    echo "$3" ;;
  id) case "$*" in
      -u) out uid ;;
      -un) echo alice ;;
      "-nG -- alice") echo "alice sudo" ;;
      "-G -- alice") echo "1000 27" ;;
      "-nG -- root") echo root ;;
      "-G -- root") echo 0 ;;
      "-nG -- bob") echo bob ;;
      "-G -- bob") echo 1001 ;;
      "-nG -- 0") echo 0 ;;
      "-G -- 0") echo 1005 ;;
      "-nG -- www-data" | "-nG -- git" | "-nG -- admin") echo "$3" ;;
      "-G -- www-data") echo 33 ;;
      "-G -- git") echo 998 ;;
      "-G -- admin") echo 0 ;;
      *) bad "$@" ;;
    esac ;;
  getent) case "$*" in passwd | shadow) out "getent-$1" ;; *) bad "$@" ;; esac ;;
  hostname) [ $# = 0 ] || bad "$@"
    echo web1.example.com ;;
  uname) case "$*" in
      -sr) echo "Linux 6.8.0" ;;
      -s) out uname-s ;;
      *) bad "$@" ;;
    esac ;;
  ssh) [ "$*" = -V ] || bad "$@"
    echo "OpenSSH_9.6p1, OpenSSL 3.0.13" >&2 ;;
  # sshd -T -C answers from out/sshd-user-NAME when the host has one for the account, else from out/sshd-user, as a Match block
  # gives some accounts other values.
  sshd) case "$*" in
      "-T -C user="*",host=localhost,addr=127.0.0.1") u=${3#user=}
        u=${u%%,*}
        if [ -f "$SHIM_FIX/out/sshd-user-$u" ]; then out "sshd-user-$u"; else out sshd-user; fi ;;
      -T) out sshd-global ;;
      *) bad "$@" ;;
    esac ;;
  find) case "$*" in
      "/ -xdev ( -path /proc -o -path /sys ) -prune -o -type f -perm -4000 -print0") out find-setuid ;;
      # The 5 finds of what a root daemon reads from a directory take whatever expression the collector gives them, and the
      # real find reads it over the tree. So an expression of `-type f` alone runs too, and leaves a link out as it does on a host.
      "/etc/polkit-1/rules.d /usr/share/polkit-1/rules.d /etc/polkit-1/localauthority /var/lib/polkit-1/localauthority "*) real_find "$@" ;;
      "/etc/ssh/sshd_config.d /usr/local/etc/ssh/sshd_config.d -maxdepth 1 "*) real_find "$@" ;;
      "/etc/sudoers.d /usr/local/etc/sudoers.d -maxdepth 1 "*) real_find "$@" ;;
      *sudoers*) bad "$@" ;; # the directories of the platforms' profiles, both of them and no other
      /*" -maxdepth 1 -name *.service") out find-units ;;
      /*" -maxdepth 2 -path *.d/*.conf") ;; # no drop-ins
      /*" -maxdepth 1 ( -type f -o -type l )" | /*" -maxdepth 1 -type f") real_find "$@" ;; # the cron paths and the script directories
      *) bad "$@" ;;
    esac ;;
  ss) [ "$*" = "-H -lntup" ] || bad "$@"
    out ss ;;
  netstat) [ "$*" = -lntup ] || bad "$@"
    out netstat ;;
  getcap) [ "$*" = "-r /usr /bin /sbin /opt /usr/local" ] || bad "$@"
    out getcap ;;
  ps) [ "$*" = "-eo comm=" ] || bad "$@"
    out ps ;;
  # sshd's lines are selected by the host's own match (sshdlog.Match), and not by the unit that a process runs in.
  journalctl) case "$*" in "--no-pager -o short-iso -q _UID=0 _TRANSPORT=syslog _EXE="*) out journalctl ;; *) bad "$@" ;; esac ;;
  mount) [ "$*" = -p ] || bad "$@"
    out mount-p ;;
  systemctl) [ "$*" = "list-units --type=service --state=running --no-legend --no-pager" ] || bad "$@"
    out systemctl ;;
  tailscale) case "$*" in version) ;; "debug prefs") out prefs ;; *) bad "$@" ;; esac ;;
  *) exit 127 ;;
esac
