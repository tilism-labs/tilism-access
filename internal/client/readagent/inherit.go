package readagent

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

const (
	// keyFD and listenerFD are the descriptors that [Start] hands the holder: the read end of the key's pipe, and the
	// listening socket, which come from ExtraFiles and so start at 3.
	keyFD      = 3
	listenerFD = 4
)

// Inherited takes the key's pipe and the listener that [Start] gave the holder's process. Before any key byte is read, it
// closes the process's memory to the user's other processes and refuses an attached tracer. It then refuses a descriptor 4 that
// is not a listening unix socket, and the caller closes the pipe and the listener.
func Inherited() (key *os.File, l *net.UnixListener, err error) {
	if err := closeMemory(); err != nil {
		return nil, nil, fmt.Errorf("readagent: closing the holder's memory to other processes: %w", err)
	}
	sockFile := os.NewFile(listenerFD, "listener")
	defer func() { _ = sockFile.Close() }()
	l, err = listenerOf(sockFile)
	if err != nil {
		return nil, nil, err
	}
	return os.NewFile(keyFD, "key"), l, nil
}

var getsockoptInt = unix.GetsockoptInt

var errNotListening = errors.New("it is not accepting connections")

// checkListening is nil when the socket fd is listening. Only when SO_ACCEPTCONN fails with ENOPROTOOPT is an unconnected
// stream socket that is bound to a path taken as listening, and no accept is tried, because on a real listener it could
// take a client's connection and drop it. Any other error fails closed.
func checkListening(fd int) error {
	accepting, err := getsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	switch {
	case err == nil && accepting != 0:
		return nil
	case err == nil:
		return errNotListening
	case !errors.Is(err, unix.ENOPROTOOPT):
		return err
	}
	typ, err := getsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil {
		return err
	}
	if typ != unix.SOCK_STREAM {
		return fmt.Errorf("it has socket type %d, not a stream", typ)
	}
	return unconnectedAndBound(fd)
}

// unconnectedAndBound is nil for a stream socket that has no peer and is bound to a path. getpeername must fail with
// ENOTCONN, and any other answer refuses.
func unconnectedAndBound(fd int) error {
	if _, err := unix.Getpeername(fd); !errors.Is(err, unix.ENOTCONN) {
		if err == nil {
			return errors.New("it is connected")
		}
		return err
	}
	name, err := unix.Getsockname(fd)
	if err != nil {
		return err
	}
	// An unbound socket has an empty name, which Linux's x/sys shows as the abstract name "@". The "" arm is reachable on
	// darwin only.
	if un, ok := name.(*unix.SockaddrUnix); !ok || un.Name == "" || un.Name == "@" {
		return fmt.Errorf("it is not bound to a unix path, but to %#v", name)
	}
	return nil
}

// listenerOf is the listening unix socket that f is, or an error. It copies the descriptor, so the caller closes f.
func listenerOf(f *os.File) (*net.UnixListener, error) {
	conn, err := f.SyscallConn()
	if err != nil {
		return nil, fmt.Errorf("readagent: descriptor %d: %w", listenerFD, err)
	}
	var listenErr error
	if err := conn.Control(func(fd uintptr) { listenErr = checkListening(int(fd)) }); err != nil {
		return nil, fmt.Errorf("readagent: descriptor %d: %w", listenerFD, err)
	}
	if listenErr != nil {
		return nil, fmt.Errorf("readagent: descriptor %d is not a listening socket: %w", listenerFD, listenErr)
	}
	l, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("readagent: descriptor %d: %w", listenerFD, err)
	}
	ul, ok := l.(*net.UnixListener)
	if !ok {
		_ = l.Close()
		return nil, fmt.Errorf("readagent: descriptor %d is a %T, not a unix socket", listenerFD, l)
	}
	return ul, nil
}
