package secretstore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/tilism-labs/tilism-access/internal/client/unixpeer"
)

const (
	secretsName  = "org.freedesktop.secrets"
	servicePath  = dbus.ObjectPath("/org/freedesktop/secrets")
	serviceIface = "org.freedesktop.Secret.Service"
	collectIface = "org.freedesktop.Secret.Collection"
	itemIface    = "org.freedesktop.Secret.Item"
	promptIface  = "org.freedesktop.Secret.Prompt"
	sessionIface = "org.freedesktop.Secret.Session"
	nameHasOwner = "org.freedesktop.DBus.NameHasOwner"
	// plainAlgorithm sends a secret unencrypted. It is safe only because [dialSecretService] has checked whose socket
	// it is.
	plainAlgorithm = "plain"
	callTimeout    = 5 * time.Second
)

type dbusSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

type dbusAPI struct {
	conn    *dbus.Conn
	session dbus.ObjectPath
}

// connectBus opens the session on the bus that getenv names. It returns [errAbsent] when there is no bus and when no
// keyring owns the Secret Service's name, which is not started here.
func connectBus(ctx context.Context, getenv func(string) string) (secretAPI, error) {
	path, err := busPath(getenv)
	if err != nil {
		return nil, err
	}
	api, err := dialSecretService(ctx, path)
	if err != nil {
		return nil, err // not the nil *dbusAPI, which would be a non-nil secretAPI
	}
	return api, nil
}

// dialSecretService connects to the unix socket at path, checks that the process behind it runs as this user, and only
// then speaks D-Bus over it. It uses none of godbus's own dialers, which start a bus or dial without the check.
func dialSecretService(ctx context.Context, path string) (*dbusAPI, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("dialing the session bus: %w", err)
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("dialing a unix socket gave a %T", c)
	}
	if err := unixpeer.Check(uc, os.Geteuid()); err != nil {
		_ = uc.Close()
		return nil, err
	}
	conn, err := handshake(uc)
	if err != nil {
		return nil, err
	}
	a := &dbusAPI{conn: conn}
	if err := a.start(ctx); err != nil {
		a.Close()
		return nil, err
	}
	return a, nil
}

// handshake authenticates as this user, says hello to the bus and returns the connection, which owns uc from then on.
// The handshake has no context, so a deadline on the socket bounds it, and it is lifted when the handshake is done.
func handshake(uc *net.UnixConn) (*dbus.Conn, error) {
	if err := uc.SetDeadline(time.Now().Add(callTimeout)); err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("setting the handshake's deadline: %w", err)
	}
	conn, err := dbus.NewConn(uc)
	if err != nil {
		_ = uc.Close()
		return nil, fmt.Errorf("starting a D-Bus connection: %w", err)
	}
	if err := conn.Auth([]dbus.Auth{dbus.AuthExternal(strconv.Itoa(os.Geteuid()))}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("authenticating to the bus: %w", err)
	}
	if err := conn.Hello(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("saying hello to the bus: %w", err)
	}
	if err := uc.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("lifting the handshake's deadline: %w", err)
	}
	return conn, nil
}

// start checks that a keyring owns the Secret Service's name, which an activatable name without an owner does not, and
// opens a plain session on it.
func (a *dbusAPI) start(ctx context.Context) error {
	var owned bool
	if err := callOn(ctx, a.conn.BusObject(), nameHasOwner, []any{&owned}, secretsName); err != nil {
		return fmt.Errorf("asking who owns %s: %w", secretsName, err)
	}
	if !owned {
		return errAbsent
	}
	var output dbus.Variant
	if err := a.call(ctx, servicePath, serviceIface+".OpenSession", []any{&output, &a.session}, plainAlgorithm, dbus.MakeVariant("")); err != nil {
		return fmt.Errorf("opening a session: %w", err)
	}
	return nil
}

func callOn(ctx context.Context, obj dbus.BusObject, method string, out []any, args ...any) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	return obj.CallWithContext(ctx, method, 0, args...).Store(out...)
}

func (a *dbusAPI) call(ctx context.Context, path dbus.ObjectPath, method string, out []any, args ...any) error {
	return callOn(ctx, a.conn.Object(secretsName, path), method, out, args...)
}

func (a *dbusAPI) ReadAlias(ctx context.Context, name string) (dbus.ObjectPath, error) {
	var collection dbus.ObjectPath
	err := a.call(ctx, servicePath, serviceIface+".ReadAlias", []any{&collection}, name)
	return collection, err
}

func (a *dbusAPI) SearchItems(ctx context.Context, attrs map[string]string) (unlocked, locked []dbus.ObjectPath, err error) {
	err = a.call(ctx, servicePath, serviceIface+".SearchItems", []any{&unlocked, &locked}, attrs)
	return unlocked, locked, err
}

func (a *dbusAPI) Unlock(ctx context.Context, items []dbus.ObjectPath) (prompt dbus.ObjectPath, err error) {
	var unlocked []dbus.ObjectPath
	err = a.call(ctx, servicePath, serviceIface+".Unlock", []any{&unlocked, &prompt}, items)
	return prompt, err
}

func (a *dbusAPI) CreateItem(ctx context.Context, collection dbus.ObjectPath, label string, attrs map[string]string, value []byte, replace bool) (item, prompt dbus.ObjectPath, err error) {
	props := map[string]dbus.Variant{
		itemIface + ".Label":      dbus.MakeVariant(label),
		itemIface + ".Attributes": dbus.MakeVariant(attrs),
	}
	secret := dbusSecret{Session: a.session, Parameters: []byte{}, Value: value, ContentType: "application/octet-stream"}
	err = a.call(ctx, collection, collectIface+".CreateItem", []any{&item, &prompt}, props, secret, replace)
	return item, prompt, err
}

func (a *dbusAPI) GetSecret(ctx context.Context, item dbus.ObjectPath) ([]byte, error) {
	var secret dbusSecret
	if err := a.call(ctx, item, itemIface+".GetSecret", []any{&secret}, a.session); err != nil {
		return nil, err
	}
	return secret.Value, nil
}

func (a *dbusAPI) Delete(ctx context.Context, item dbus.ObjectPath) (prompt dbus.ObjectPath, err error) {
	err = a.call(ctx, item, itemIface+".Delete", []any{&prompt})
	return prompt, err
}

// Prompt subscribes to the prompt's Completed signal before it starts the prompt, so that no answer is missed.
func (a *dbusAPI) Prompt(ctx context.Context, prompt dbus.ObjectPath) (bool, error) {
	match := []dbus.MatchOption{
		dbus.WithMatchSender(secretsName),
		dbus.WithMatchObjectPath(prompt),
		dbus.WithMatchInterface(promptIface),
		dbus.WithMatchMember("Completed"),
	}
	if err := a.conn.AddMatchSignalContext(ctx, match...); err != nil {
		return false, fmt.Errorf("subscribing to the prompt: %w", err)
	}
	defer func() { _ = a.conn.RemoveMatchSignal(match...) }()
	signals := make(chan *dbus.Signal, 8)
	a.conn.Signal(signals)
	defer a.conn.RemoveSignal(signals)
	if err := a.call(ctx, prompt, promptIface+".Prompt", nil, ""); err != nil {
		return false, fmt.Errorf("starting the prompt: %w", err)
	}
	for {
		select {
		case sig, ok := <-signals:
			switch {
			case !ok:
				return false, errors.New("the bus connection closed")
			case sig.Path != prompt || sig.Name != promptIface+".Completed":
				continue
			case len(sig.Body) != 2:
				return false, fmt.Errorf("the prompt's answer has %d fields, not 2", len(sig.Body))
			}
			dismissed, isBool := sig.Body[0].(bool)
			if !isBool {
				return false, fmt.Errorf("the prompt's answer is a %T, not a bool", sig.Body[0])
			}
			return dismissed, nil
		case <-ctx.Done():
			// ctx has ended, so the prompt is dismissed on a context that keeps only its values.
			_ = a.call(context.WithoutCancel(ctx), prompt, promptIface+".Dismiss", nil)
			return false, ctx.Err()
		}
	}
}

// Close ends the session, which a keyring may keep after its connection goes away, and then the connection.
func (a *dbusAPI) Close() {
	if a.session != "" {
		_ = a.call(context.Background(), a.session, sessionIface+".Close", nil)
	}
	_ = a.conn.Close()
}
