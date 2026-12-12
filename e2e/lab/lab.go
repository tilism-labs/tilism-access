package lab

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Label is the label key of every container and network that a Lab makes, with the ID of the run as its value.
const Label = "tilism.e2e"

const namePrefix = "tilism-e2e-"

const (
	buildWorkers = 3
	// buildTimeout bounds 1 image build, which is detached from the test that asked for it, so that a test that gives
	// up does not fail every other row that waits for the same build.
	buildTimeout = 25 * time.Minute
)

type Init int

const (
	Systemd Init = iota
	OpenRC
	Sysvinit
)

type Lab struct {
	id      string
	context fs.FS
	slots   chan struct{}
	mu      sync.Mutex
	images  map[string]*image
	network *Network
}

type image struct {
	once sync.Once
	tag  string
	err  error
}

func New(buildContext fs.FS) (*Lab, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("lab: run ID: %w", err)
	}
	return &Lab{id: hex.EncodeToString(b), context: buildContext, slots: make(chan struct{}, buildWorkers), images: map[string]*image{}}, nil
}

// swept are the kinds of Docker object that carry the label, each with the command that lists its IDs and the one that removes
// them. The containers come first because a network with a container on it cannot be removed.
var swept = []struct{ list, remove []string }{
	{[]string{"ps", "-aq"}, []string{"rm", "-f", "-v"}},
	{[]string{"network", "ls", "-q"}, []string{"network", "rm"}},
}

// Sweep removes every container and network on the daemon that carries the label, whatever its value, including those of any live
// run, so a daemon belongs to 1 run at a time. A run that Go killed never reaches its t.Cleanup, and nothing else removes what it
// started.
func (l *Lab) Sweep(ctx context.Context) error {
	for _, kind := range swept {
		res, err := docker(ctx, nil, append(kind.list, "--filter", "label="+Label)...)
		if err != nil {
			return err
		}
		ids := strings.Fields(string(res.Stdout))
		if len(ids) == 0 {
			continue
		}
		if _, err := docker(ctx, nil, append(kind.remove, ids...)...); err != nil {
			return err
		}
	}
	l.mu.Lock()
	l.network = nil
	l.mu.Unlock()
	return nil
}

// Image builds the image of service from the Dockerfile at dockerfile in the build context, once, and returns its tag. A
// dockerfile of the form file#stage builds that stage of file. A second call for the same service waits for the first and
// returns its answer.
func (l *Lab) Image(service, dockerfile string) (string, error) {
	l.mu.Lock()
	img := l.images[service]
	if img == nil {
		img = &image{}
		l.images[service] = img
	}
	l.mu.Unlock()
	img.once.Do(func() { img.tag, img.err = l.build(service, dockerfile) })
	return img.tag, img.err
}

func (l *Lab) build(service, dockerfile string) (string, error) {
	tarball, err := contextTar(l.context)
	if err != nil {
		return "", err
	}
	l.slots <- struct{}{}
	defer func() { <-l.slots }()
	ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	defer cancel()
	tag := "tilism-e2e/" + service + ":latest"
	file, stage, _ := strings.Cut(dockerfile, "#")
	args := []string{"build", "--progress=plain", "-f", file, "-t", tag}
	if stage != "" {
		args = append(args, "--target", stage)
	}
	res, err := docker(ctx, tarball, append(args, "-")...)
	switch {
	case err != nil:
		return "", fmt.Errorf("lab: build %s: %w\n%s", service, err, res.Combined())
	case res.Exit != 0:
		return "", fmt.Errorf("lab: build %s: exit %d\n%s", service, res.Exit, res.Combined())
	}
	return tag, nil
}

func contextTar(fsys fs.FS) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == "." {
			return err
		}
		if d.IsDir() {
			return tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: path + "/", Mode: 0o755})
		}
		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: path, Mode: 0o644, Size: int64(len(data))}); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("lab: build context: %w", err)
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("lab: build context: %w", err)
	}
	return buf.Bytes(), nil
}

var unnameable = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)

// Name is the name of the container that a test starts: the test's name with every run of characters that Docker does not
// take in a name made a hyphen, and the run's ID, so that 2 runs on 1 daemon never collide.
func (l *Lab) Name(testName string) string {
	return namePrefix + l.id + "-" + strings.Trim(unnameable.ReplaceAllString(testName, "-"), "-")
}
