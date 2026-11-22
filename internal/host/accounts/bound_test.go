package accounts

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tilism-labs/tilism-access/internal/host/runner"
)

func hangs(tool string) func(runner.Cmd) ([]byte, error) {
	return func(c runner.Cmd) ([]byte, error) {
		if c.Name != tool {
			return nil, nil
		}
		<-c.Ctx.Done()
		return nil, errors.New("signal: killed")
	}
}

func TestACallThatHangsEndsAtItsBoundWithADeadlineError(t *testing.T) {
	for _, row := range []struct {
		name string
		tool string
		run  func(Env, context.Context) error
	}{
		{"a step's useradd", "useradd", func(e Env, ctx context.Context) error {
			_, err := e.runSteps(ctx, []Step{{Kind: CreateAccount, Account: "web"}}, nil)
			return err
		}},
		{"a read's getent", "getent", func(e Env, ctx context.Context) error {
			_, _, err := e.Gone(ctx, Record{Created: []string{"web"}})
			return err
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			f := installed("useradd", "getent")
			f.Script = hangs(row.tool)
			env := newEnv(t, f, f, t.TempDir())
			env.CallTimeout = 50 * time.Millisecond
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			err := row.run(env, ctx)
			if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				t.Errorf("error %v, the run's context ended %v; want a deadline error from the call's bound while the run's context is live", err, ctx.Err())
			}
		})
	}
}

func TestAnApplyOfManyAccountsWhoseIDHangsEndsAfterOneBound(t *testing.T) {
	const accounts = 5
	f := installed()
	wanted, passwd, shadow := map[string]Access{}, map[string]string{}, ""
	for i := range accounts {
		name := fmt.Sprintf("web%d", i)
		wanted[name] = Access{}
		passwd["getent passwd "+name] = name + ":x:" + fmt.Sprint(1001+i) + "::/home/" + name + ":/bin/bash\n"
		passwd[sshdFor(name)] = sshdSays(".ssh/authorized_keys")
		shadow += name + ":!:19000:::::\n"
	}
	answer := answers(passwd)
	ids := 0
	f.Script = func(c runner.Cmd) ([]byte, error) {
		if c.Name != "id" {
			return answer(c)
		}
		ids++
		<-c.Ctx.Done()
		return nil, errors.New("signal: killed")
	}
	env := newEnv(t, f, f, t.TempDir())
	env.Host = fstest.MapFS{"etc/shadow": {Data: []byte(shadow)}, "etc/ssh/sshd_config": {}}
	env.CallTimeout = 50 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	_, err := env.Apply(ctx, linuxWant(wanted, ""), Record{}, nil)
	if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || ids != 1 {
		t.Errorf("Apply = %v with the run's context ended %v, and id ran %d times; want a deadline error from the bound and 1 run of id", err, ctx.Err(), ids)
	}
}

// A step is as long as its document, so it is not bounded as a whole: many calls that each end under the bound go on past
// it, and every one runs.
func TestAStepOfManyCallsThatEachEndUnderTheBoundIsNotCut(t *testing.T) {
	const calls, each, bound = 12, 25 * time.Millisecond, 250 * time.Millisecond
	f := installed("usermod", "gpasswd")
	f.Script = func(c runner.Cmd) ([]byte, error) {
		select {
		case <-time.After(each):
			return nil, nil
		case <-c.Ctx.Done():
			return nil, c.Ctx.Err()
		}
	}
	env := newEnv(t, f, f, t.TempDir())
	env.CallTimeout = bound
	steps := make([]Step, calls)
	for i := range steps {
		steps[i] = Step{Kind: AddToGroup, Account: "web", Group: "www"}
	}
	ran, err := env.runSteps(t.Context(), steps, nil)
	if err != nil || len(ran) != calls {
		t.Errorf("ran %d of %d steps, error %v; want all of them, since no call passed its bound", len(ran), calls, err)
	}
}
