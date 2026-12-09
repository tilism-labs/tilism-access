# Targets run in the build image through ci/compose.yaml, on a developer machine and in CI alike, so a host needs
# only Docker, make and git. Inside the image (make shell, TILISM_BUILD_IMAGE=1) they run directly, but that shell
# has no network, so vuln, get, and download on an empty module cache only work from the host. --build rebuilds the
# image when ci/ changed, so a stale local image cannot pass what CI would fail.
# The compose project name comes from this checkout's path, so checkouts never share an image or a build cache
# (ci/compose.yaml says why).
PROJECT := tla-$(shell printf %s "$(CURDIR)" | git hash-object --stdin | cut -c1-12)
COMPOSE := HOST_UID=$(shell id -u) HOST_GID=$(shell id -g) docker compose -p $(PROJECT) -f ci/compose.yaml
# The module cache and the crate registry are 1 volume each per user, shared by every checkout (ci/compose.yaml says why
# that is safe), and `make clean` leaves them. A PROJECT given on the command line, as CI does, keeps them per project,
# named $(PROJECT)_gomod and so on: CI's golden image holds the caches of tla-ci under those names.
ifneq ($(origin PROJECT),command line)
SHARED := tla-shared-$(shell id -u)
export TLA_SHARED_VOLUMES := true
export TLA_GOMOD_VOLUME := $(SHARED)-gomod
export TLA_CARGO_REGISTRY_VOLUME := $(SHARED)-cargo-registry
CREATE_SHARED := docker volume create $(TLA_GOMOD_VOLUME) && docker volume create $(TLA_CARGO_REGISTRY_VOLUME)
endif
# --build, unless `make t0` has built the images itself (see t0 below) and empties it for its checks.
BUILD ?= --build
ifeq ($(TILISM_BUILD_IMAGE),)
RUN := $(COMPOSE) run $(BUILD) --rm build
RUN_WRITE := $(COMPOSE) run $(BUILD) --rm write
RUN_DOWNLOAD := $(COMPOSE) run $(BUILD) --rm download
RUN_GET := $(COMPOSE) run $(BUILD) --rm get
RUN_ROOT := $(COMPOSE) run $(BUILD) --rm root
RUN_SWIFT := $(COMPOSE) run --rm swift
PULL_SWIFT := $(COMPOSE) pull --quiet swift
RUN_E2E := $(COMPOSE) run $(BUILD) --rm e2e-build
# The services that t0's checks run (directly, or through ci/cargo-home.sh), which all build the same Dockerfile.
BUILD_T0_IMAGES := $(COMPOSE) build build download get write
else
RUN :=
RUN_WRITE :=
RUN_DOWNLOAD :=
RUN_GET :=
RUN_ROOT :=
RUN_SWIFT :=
PULL_SWIFT :=
RUN_E2E :=
BUILD_T0_IMAGES :=
CREATE_SHARED :=
endif

# Where `make decode-swift` leaves the Swift bindings and the library they were generated from, in the cargo volume.
SWIFT_OUT := /cache/cargo/swift

# Host binaries ship for these targets, so every package must build for each.
PLATFORMS := linux/amd64 linux/arm64 freebsd/amd64

# The owner's tool also ships inside the Mac app, so it builds for the Mac, and cmd/tilism's deps test holds the host
# packages that it links to a short list. Only its packages build for these, since a host binary never runs there.
CLI_PLATFORMS := darwin/arm64

# How long each fuzz target runs. t0 doesn't fuzz: the checked-in seed corpus runs in every `make test`, and the
# nightly fuzz workflow on main runs `make fuzz FUZZTIME=2m`. A short PR run found little and grew t0 by each target.
FUZZTIME ?= 30s

.PHONY: t0 t1 t2 t3 floor floor-build clean shared-volumes download offline tidy lint proto test test-heavy memtest stress fuzz difffuzz cross vuln licences decode decode-swift decode-cargo-home cache-isolation anyuid generate fmt get decode-cargo image shell shell-write vectors

## t0: everything a PR must pass before merge (testing tier T0)
# The checks are independent, so a sub-make runs them T0_JOBS at a time, after download has run alone. Output is kept
# per target so that a failure reads as one block, and the longest targets come first so that none starts last.
# They share the module and build caches, which Go and golangci-lint lock per entry, and each `compose run` gets its
# own container name.
# The images are built here, once, and the checks run with BUILD empty. A --build run is a cache hit for the layers but
# still exports the image and names it, and 2 runs that name the same tag at once can fail with `image "...": already
# exists` (seen with the containerd image store). Each service has its own tag, so the 1 build below names each once.
# A CI VM has 4,608 MiB (3,584 until 2026-11-27, #1662), and about 1 GiB of that is the guest's own, so the checks
# that run together must peak under about 3.5 GiB. Measured on 4 CPUs with warm caches, as the containers' anonymous
# and tmpfs memory, the checks peaked at test 2,183 MiB, decode 1,819, lint 1,742 (with a cold lint cache and GOMEMLIMIT
# unset; see LINT_GOMEMLIMIT), vuln 1,320, cross 647, and 540 or less for the rest. The test has grown since: on
# 2026-11-27 it ran alone for the last 14 minutes of a t0 and took the guest to 3,464 MiB, most of it
# internal/client/publish's race binary, which peaks at about 2 GiB by itself (#1821).
# 3 jobs ran as fast as 2, and the other checks one after another take about 440 s, less than the test alone, so 2 jobs
# cost no time and leave at most 1 of them beside the test. T0_TEST_GOGC=25 makes the collector keep the heap, and the
# race detector's shadow of it, small: in 2 runs the test peaked at 1,398 and 1,472 MiB instead of 2,183, and took about
# 18% longer. The sums below take the higher run.
# decode runs alone, before the rest, because it cannot be made to fit beside the test. On a cold cargo cache (a fresh
# VM) it peaked at 1,795 MiB on 4 CPUs, and 1,795 + the test's 1,472 + 512 for subprocesses was 3,779 MiB, over the 3,584
# guests of the time. The test's own peak has since passed 2 GiB, so the sum is over 4,608 too.
# The peak is 1 rustc process, uniffi_bindgen's, at about 1.9 GiB, so fewer cargo jobs barely lower it: CARGO_BUILD_JOBS=2
# peaked at 1,799 MiB and 1 at 1,605, which still leaves the sum 5 MiB over, and 1 job takes 302 s against 154. Cutting
# the debug info of the dev profile did not lower it either (1,817 MiB). Running decode first costs its 154 s, and a
# decode that fails stops t0 before the test starts.
T0_JOBS ?= 2
T0_TEST_GOGC ?= 25
# T0_TEST_SHORT runs the test check with -short, so the heavy tests wait for the nightly and the release gate (see
# TEST_SHORT).
T0_TEST_SHORT ?= 1
# A PR's t0 (TEST_SKIP_UNREACHED set, see test below) skips decode and licences when ci/check-needed.sh says that
# the diff cannot reach them. The script runs here, when make reads this file, because the recipe needs its answers to
# choose the targets, and only for `make t0` itself, not for the sub-makes that t0 starts. It prints each decision and
# reason to the log, and anything but "false" leaves the check in. Pushes to main, the nightly and manual runs leave the
# variable empty and run every check. vuln is never skipped: govulncheck takes about 3 s, and any .go change can make a
# known vulnerability reachable.
T0_SKIPPABLE := decode licences
ifneq ($(and $(filter t0,$(MAKECMDGOALS)),$(TEST_SKIP_UNREACHED)),)
T0_SKIPPED := $(foreach c,$(T0_SKIPPABLE),$(if $(filter false,$(shell bash ci/check-needed.sh $(c))),$(c)))
endif
T0_CHECKS := test cross vuln lint decode-cargo-home cache-isolation anyuid licences tidy proto offline
t0:
	$(BUILD_T0_IMAGES)
	$(if $(filter decode,$(T0_SKIPPED)),echo "make t0: decode skipped",$(MAKE) BUILD= decode)
	$(MAKE) -j$(T0_JOBS) --output-sync=target BUILD= TEST_GOGC=$(T0_TEST_GOGC) TEST_SHORT=$(T0_TEST_SHORT) $(filter-out $(T0_SKIPPED),$(T0_CHECKS))

## t2: run the TestRoot* tests as root in a container, and fail on any skip (testing tier T2)
# Only a tla-ci runner whose Docker daemon is rootless may run it, because the root service lets a test act as root with
# a capability set that a developer machine should not hand to project code. Under a rootless daemon that root is the
# runner user's own uid, so the capabilities reach nothing of the host's. The host checks come before any container
# starts, and download runs after them. The daemon check reads the list of security options from the same daemon that
# the containers use, and takes only an entry that is exactly `name=rootless`: a substring of the whole output would
# match any option that merely mentions it. The marker file is the second check, and citier.Require looks for it again
# inside. Piping loses go test's exit status, so ci/rootcheck fails on a failed package and on a run with no root test.
# A root test that needs a mount, a sysctl or real root on the host does not belong here, because a rootless daemon
# cannot give it any of those: it belongs in T3, which runs in a disposable VM.
# Only the packages that hold a TestRoot test are built and run, because -race over every package costs minutes that
# compile code with no root test in it. The container finds them at run time, so a new root test needs no edit here:
# go list gives each package of this module its import path and directory, and a package counts when a _test.go file
# in its directory has a line that starts with `func TestRoot`. That leaves out a nested module, which `./...` also
# skips. An empty list stops the run here, before go test could fall back to the package in the working directory.
RUNNER_MARKER := /etc/tla-ci/marker
t2:
	@test -f "$(RUNNER_MARKER)" || { echo "make t2 stops: $(RUNNER_MARKER) is missing, and only a tla-ci runner has it"; exit 1; }
	@docker info --format '{{json .SecurityOptions}}' | jq -e 'index("name=rootless") != null' >/dev/null || { echo "make t2 stops: the Docker daemon at DOCKER_HOST=$${DOCKER_HOST:-(unset)} does not list name=rootless in its security options, and T2 runs only against a rootless daemon"; exit 1; }
	$(MAKE) download
	$(RUN_ROOT) sh -c 'pkgs=$$(go list -f "{{.ImportPath}} {{.Dir}}" ./... | while read -r p d; do grep -qs "^func TestRoot" "$$d"/*_test.go && echo "$$p"; done | sort) && test -n "$$pkgs" || { echo "make t2 stops: no package holds a TestRoot test"; exit 1; }; echo "T2 runs:" $$pkgs; go test -race -count=1 -json -run "^TestRoot" $$pkgs | go run ./ci/rootcheck'

## t1: run each OpenSSH row's real sshd under its init in a container, and the sysvinit install, and fail on any skip (testing tier T1)
# Only a tla-ci runner VM may run it, so it checks for the runner marker and a virtual machine before any build or
# container. The TestT1* tests drive Docker, which the build image must not have, so the image only builds what the VM
# runs: the e2e-build service puts tlmaccess-apply, the 2 test binaries, test2json and rootcheck in dist/e2e, and the VM
# runs the test binaries as the caller. dist/e2e is made here first, so that it is the caller's and not a directory that
# Docker made as root. The install test (e2e/install) finds its fixture, the signed releases that mkfixture builds,
# in its own binary's directory, so that directory is made empty (mkfixture refuses any other) and the binary goes in
# it after the fixture. Only its TestT1* test runs here: TestT3InstallOnDebian installs on the machine it runs on, as
# root, under systemd as PID 1, which only a scratch VM gives it, and the job's account is neither. test2json turns
# a binary's output into the JSON that go test -json prints, and ci/rootcheck judges it as for t2: a pipe loses the
# binary's own exit status, but test2json reports a failed exit as a failed package. Each binary has its own pipe, so
# that 1 package cannot satisfy rootcheck's need of a passed test for the other.
t1:
	@test -f "$(RUNNER_MARKER)" || { echo "make t1 stops: $(RUNNER_MARKER) is missing, and only a tla-ci runner VM has it"; exit 1; }
	@systemd-detect-virt --vm -q || { echo "make t1 stops: systemd-detect-virt --vm reports no virtual machine, and T1 runs only in one"; exit 1; }
	$(MAKE) download
	mkdir -p dist/e2e
	$(RUN_E2E) sh -c 'export CGO_ENABLED=0 GOOS=linux; go build -o /dist/e2e/tlmaccess-apply ./cmd/tlmaccess-apply && go test -c -o /dist/e2e/t1.test ./e2e/t1 && rm -rf /dist/e2e/install && go run ./e2e/install/mkfixture /dist/e2e/install && go test -c -o /dist/e2e/install/install.test ./e2e/install && go build -o /dist/e2e/test2json cmd/test2json && go build -o /dist/e2e/rootcheck ./ci/rootcheck'
	dist/e2e/test2json -p github.com/tilism-labs/tilism-access/e2e/t1 dist/e2e/t1.test -test.v=test2json -test.run '^TestT1' -test.count=1 -test.timeout=35m -t1.apply=dist/e2e/tlmaccess-apply | dist/e2e/rootcheck -prefix TestT1
	dist/e2e/test2json -p github.com/tilism-labs/tilism-access/e2e/install dist/e2e/install/install.test -test.v=test2json -test.run '^TestT1' -test.count=1 -test.timeout=35m | dist/e2e/rootcheck -prefix TestT1

## t3: boot a disposable VM for each TestT3 test, install the build in it and log the owner in, and fail on any skip (testing tier T3)
# Only a tla-ci runner VM that has KVM may run it, so it makes the 2 host checks of t1 above and a third, for /dev/kvm, before any
# build or container. The tests drive Docker and ssh, which the build image must not have, so the image only builds what the VM
# runs: the release that each guest installs (e2e/install/mkfixture signs it with a key made for the run, and its binaries
# pin that key), the test binary, test2json and rootcheck, all in dist/e2e. The fixture directory is removed first, because
# mkfixture refuses a directory that holds anything. TMPDIR is dist/t3, which the tests make their directories in, so that a
# guest's overlay, seed and key sit on the job's disk and never in /tmp, which is memory. OS names the guest, and ImageFor in
# e2e/internal/vm names the image that it pins. A skip, a failure or a run with no TestT3 test fails the job, as in t1.
OS ?= debian-13
t3:
	@test -f "$(RUNNER_MARKER)" || { echo "make t3 stops: $(RUNNER_MARKER) is missing, and only a tla-ci runner VM has it"; exit 1; }
	@systemd-detect-virt --vm -q || { echo "make t3 stops: systemd-detect-virt --vm reports no virtual machine, and T3 runs only in one"; exit 1; }
	@test -c /dev/kvm || { echo "make t3 stops: /dev/kvm is missing, and a T3 guest runs under KVM"; exit 1; }
	$(MAKE) download
	rm -rf dist/e2e/t3-fixture dist/t3
	mkdir -p dist/e2e dist/t3
	$(RUN_E2E) sh -c 'export CGO_ENABLED=0 GOOS=linux; go run ./e2e/install/mkfixture /dist/e2e/t3-fixture && go test -c -o /dist/e2e/t3.test ./e2e/t3 && go build -o /dist/e2e/test2json cmd/test2json && go build -o /dist/e2e/rootcheck ./ci/rootcheck'
	TMPDIR=$(CURDIR)/dist/t3 dist/e2e/test2json -p github.com/tilism-labs/tilism-access/e2e/t3 dist/e2e/t3.test -test.v=test2json -test.run '^TestT3' -test.count=1 -test.timeout=30m -t3.os=$(OS) -t3.fixture=dist/e2e/t3-fixture | dist/e2e/rootcheck -prefix TestT3

## floor: run every journey (a TestJourney test under e2e) against COORDINATOR_BIN, and fail on any skip
# The open floor suite, which access-coordinator runs from .open/access on every pin bump and nightly (#313, #759): make floor
# COORDINATOR_BIN=/path/to/tlmaccess-coordinator COORDINATOR_ROLES_SQL=/path/to/access-coordinator/deploy/postgres/roles.sql.
# It stops before any build when either file is missing. The roles file is the coordinator's own, which e2e/coord's Start runs in
# Postgres before migrate (Options.RolesSQL), so it comes from the checkout that built the binary. The build image builds what
# the caller runs: the test binary of each package that holds a TestJourney test, and the fixture of e2e/install/mkfixture
# with -tilism, whose tilism pins the key that signs the fixture's releases, so that a journey's host add installs v1 the
# way a shipped tilism installs a real release. The journeys drive Docker, a pseudo-terminal and the coordinator, so they run
# on the caller's machine, which must be Linux on amd64 (testrelease's target). TLA_REQUIRE_COORDINATOR=1 turns a journey's
# skip for a missing variable into a failure, and rootcheck fails the run on any other skip, as in t1.
# The journeys start privileged sshd containers, so the run needs a throwaway rootful VM. The first line stops it anywhere
# without the tla-ci runner marker, which is what access-coordinator's own floor target checks before it calls this one,
# so its CI job needs no change. make floor-build makes the binaries on any machine and runs none of them.
floor:
	@test -f "$(RUNNER_MARKER)" || { echo "make floor stops: $(RUNNER_MARKER) is missing, and the journeys start privileged containers that only a throwaway tla-ci runner VM may run; use make floor-build to build them without running them"; exit 1; }
	@test -n "$(COORDINATOR_BIN)" || { echo "make floor stops: set COORDINATOR_BIN to the tlmaccess-coordinator binary that the journeys run against"; exit 2; }
	@test -f "$(COORDINATOR_BIN)" && test -x "$(COORDINATOR_BIN)" || { echo "make floor stops: COORDINATOR_BIN=$(COORDINATOR_BIN) is not an executable file"; exit 2; }
	@test -f "$(COORDINATOR_ROLES_SQL)" || { echo "make floor stops: set COORDINATOR_ROLES_SQL to the coordinator's deploy/postgres/roles.sql, which the journeys' Postgres runs"; exit 2; }
	$(MAKE) floor-build
	set -e; for b in dist/e2e/floor/*.test; do COORDINATOR_BIN="$(abspath $(COORDINATOR_BIN))" COORDINATOR_ROLES_SQL="$(abspath $(COORDINATOR_ROLES_SQL))" TLA_REQUIRE_COORDINATOR=1 TILISM_BIN="$(CURDIR)/dist/e2e/floor/fixture/tilism" TLA_RELEASE_DIR="$(CURDIR)/dist/e2e/floor/fixture" dist/e2e/floor/test2json -p "$$(basename "$$b" .test)" "$$b" -test.v=test2json -test.run '^TestJourney' -test.count=1 -test.timeout=45m | dist/e2e/floor/rootcheck -prefix TestJourney; done

## floor-build: build what make floor runs into dist/e2e/floor, on any machine, and run none of it
floor-build:
	$(MAKE) download
	rm -rf dist/e2e/floor
	mkdir -p dist/e2e/floor
	$(RUN_E2E) sh -c 'export CGO_ENABLED=0 GOOS=linux; pkgs=$$(go list -f "{{.ImportPath}} {{.Dir}}" ./e2e/... | while read -r p d; do grep -qs "^func TestJourney" "$$d"/*_test.go && echo "$$p"; done | sort) && test -n "$$pkgs" || { echo "make floor-build stops: no package under e2e holds a TestJourney test"; exit 1; }; echo "floor runs:" $$pkgs; for p in $$pkgs; do go test -c -o "/dist/e2e/floor/$$(echo "$$p" | tr / _).test" "$$p" || exit 1; done && go run ./e2e/install/mkfixture -tilism /dist/e2e/floor/fixture && go build -o /dist/e2e/floor/test2json cmd/test2json && go build -o /dist/e2e/floor/rootcheck ./ci/rootcheck'

## clean: remove this checkout's containers and volumes; run it before deleting the clone
# Compose names every volume after the checkout's project, and nothing removes them when the directory goes, so they pile
# up on a developer machine. The shared module volumes belong to no project and stay, and so do the images.
clean:
	$(COMPOSE) down -v --remove-orphans

## shared-volumes: make the per-user module volumes, which a service that mounts them needs to exist first
# Compose makes a volume that it owns on first use but only looks for an external one, and docker volume create does
# nothing when it exists. Every target that starts a service waits for this, directly or through download.
shared-volumes:
	$(CREATE_SHARED)

## download: fill the module cache with what the 5 modules build, test and tidy with, and the crate cache with what decode/ builds with, so other targets run offline
# go mod download alone skips modules that only tests of dependencies need, which go mod tidy loads, and
# go mod download all writes go.sum, which is read-only here. tidy -diff fetches what tidy needs and writes nothing.
# Its verdict is make tidy's to report, so an untidy go.mod doesn't stop make test or make shell here.
# cargo fetch --locked takes exactly the crates that decode/Cargo.lock names and fails if the lock needs a change.
# It also pulls the swift image (about 1.4 GB), so that no check starts that pull inside the parallel window.
# The offline targets take it as an order-only prerequisite, so they work on a fresh clone and under make -j, and
# on a warm cache it costs a container start.
download: | shared-volumes
	$(RUN_DOWNLOAD) sh -c 'for m in . ci/lint ci/licences ci/proto/buf ci/proto/plugins; do (cd $$m && go mod download && { go mod tidy -diff >/dev/null || true; }) || exit 1; done; cd decode && cargo fetch --locked && cd tools/bindgen && cargo fetch --locked'
	$(PULL_SWIFT)

## offline: fail unless the build service's only network interface is loopback
# The isolation is a property of ci/compose.yaml that no Go test can see, and CI passes the same way with a network,
# so this is what fails if network_mode: none is lost.
offline: | download
	$(RUN) sh -c 'test "$$(ls /sys/class/net)" = lo || { echo "the build service has a network: $$(ls /sys/class/net)"; exit 1; }'
	$(RUN_SWIFT) sh -c 'test "$$(ls /sys/class/net)" = lo || { echo "the swift service has a network: $$(ls /sys/class/net)"; exit 1; }; ! touch /src/.probe 2>/dev/null || { echo "the swift service can write the tree"; exit 1; }; ! touch /cache/cargo/.probe 2>/dev/null || { echo "the swift service can write the cargo volume"; exit 1; }'

tidy: | download
	$(RUN) sh -c 'go mod tidy -diff && go mod verify && for d in ci/lint ci/proto/buf ci/proto/plugins; do (cd $$d && go mod tidy -diff && go mod verify) || exit 1; done'

## lint: lint the module, then cmd/tilism again under the archive tag, because the default run skips archive.go, and internal/difffuzz under its tag, because the default run skips its fuzz targets
# LINT_GOMEMLIMIT is the Go runtime's soft memory limit for golangci-lint, which halves lint's peak beside the test (see
# t0's budget). Measured by docker stats, which counts more than t0's anonymous and tmpfs figures, a run of ./... on 4
# CPUs with a cold lint cache peaked at 2,300 MiB with GOMEMLIMIT unset and at 1,141 MiB with 1 GiB. The limit is soft, so
# a lint that needs more runs slower and does not fail. It is set here and not in ci/compose.yaml so that it caps lint
# alone and not the tests.
LINT_GOMEMLIMIT ?= 1GiB
lint: | download
	$(RUN) env GOMEMLIMIT=$(LINT_GOMEMLIMIT) golangci-lint run ./...
	$(RUN) env CGO_ENABLED=1 GOMEMLIMIT=$(LINT_GOMEMLIMIT) golangci-lint run --build-tags archive ./cmd/tilism/...
	$(RUN) env GOMEMLIMIT=$(LINT_GOMEMLIMIT) golangci-lint run --build-tags difffuzz ./internal/difffuzz/...

## test: run every package's tests, or only the packages that ci/test-pkgs.sh says the diff can reach when TEST_SKIP_UNREACHED is set
# Most of a PR's diff is a few packages, so a PR's t0 sets TEST_SKIP_UNREACHED. Pushes to main and manual runs leave it
# empty and run every package. The script prints "./..." when it cannot decide, and an empty or failed answer runs every
# package too, so only a list that it printed can leave one out.
# TEST_TIMEOUT is per package. internal/client/publish took 1,075 s under -race on a loaded CI runner (#1509), near a
# 20-minute bound, and no test in it takes over 30 s alone, so none moves behind the heavy gate. 30 minutes leaves the
# package room under t0's 45-minute job timeout, and a slow runner then fails no package with no test at fault (#1024
# tracks the package's run time).
TEST_SKIP_UNREACHED ?=
TEST_TIMEOUT ?= 30m
# TEST_GOGC is the garbage collector's GOGC for the build and the test binaries. Empty leaves Go's default of 100, which
# is fastest on a developer machine; t0 sets it (see T0_TEST_GOGC).
TEST_GOGC ?=
# TEST_SHORT, when set, passes -short, which skips the heavy tests: a test that takes
# over 30 s alone, and any memory, load or soak test. t0 sets it (see T0_TEST_SHORT), so a PR does not wait for them.
# They run through test-heavy in nightly.yml's heavy job. Release prep dispatches that workflow on the candidate commit
# before it tags, and waits for the run to finish, so that a tag is not cut on a commit whose heavy tests have not
# passed. The `v*` tag push runs the workflow again after the tag exists, which makes that run a check and not the
# gate. Release prep is not written yet; it is a release-only item.
TEST_SHORT ?=
# go test -json goes through ci/testlines, which prints go test's own output, 1 TLA-TESTFAIL line per failed test that
# has no failed subtest and 1 TLA-TESTPKG line per package, for the flake collector (tilism/access#1677; the contract is
# in ci/testlines). The recipe runs in bash and not sh, because the image's sh is dash, which has no pipefail, and
# without pipefail the pipe would end with testlines' status and hide a failed test. With it the status is go test's, or
# testlines' when that fails, and testlines fails only on input that is not go test -json or a pipe it can't read or
# write. GOGC goes to go test alone,
# so that testlines' build does not run under t0's small-heap setting.
test: | download
	$(RUN) bash -c 'set -eo pipefail; pkgs=./...; if [ -n "$$1" ]; then pkgs=$$(bash ci/test-pkgs.sh) || pkgs=; pkgs=$${pkgs:-./...}; fi; env $(if $(TEST_GOGC),GOGC=$(TEST_GOGC)) go test -json -race $(if $(TEST_SHORT),-short) -count=1 -timeout=$(TEST_TIMEOUT) $$pkgs | go run ./ci/testlines' bash '$(TEST_SKIP_UNREACHED)'

## test-heavy: run every test, the heavy ones included, with t0's memory settings (nightly.yml's heavy job)
# A one-job CI VM has 4,608 MiB, so this takes the collector setting that t0 gives the test (T0_TEST_GOGC) and the same
# TEST_TIMEOUT, and leaves TEST_SHORT empty. It is a target so that the workflow does not copy those values.
test-heavy:
	$(MAKE) TEST_GOGC=$(T0_TEST_GOGC) TEST_SHORT= test

## memtest: run the memory tests that skip under the race detector, 1 at a time, without it
# MEMTESTS lists each as package:test. Apply's revocation pass at full rooms took 736 s under -race on the CI host and took
# internal/host/apply past TEST_TIMEOUT in make test (#1507), and without it 99 s. The audit store's full-size state peaks
# at 4.0 GB under -race, which the guest OOM killer ends, and at 1.5 GB without it. Both measure what the detector, whose
# memory is outside the Go heap, does not change. They are heavy tests, so no PR tier
# runs them: the nightly workflow does, and a release tag waits for them to pass. TEST_GOGC is left out because the
# revocation test measures the heap under the collector that apply runs with.
# The timeout is the revocation test's, 3 times the run of about 170 s that CI's runners take (1.7 times the CI host's), so that a
# regression fails fast and doesn't hold a runner. -v prints each case's peak, which a flake is judged by. A run in which
# a test did not pass fails, so that a rename that leaves -run matching nothing cannot pass by testing nothing.
MEMTESTS := internal/host/apply:TestTheRevocationPassAtFullRoomsStaysWithinApplysMemoryLimit internal/client/audit:TestFullSizeStateSetsTheReadCap
memtest: | download
	$(RUN) sh -c 'for m in $(MEMTESTS); do p=$${m%%:*} t=$${m#*:}; out=$$(go test -v -count=1 -timeout=9m -run "^$$t\$$" ./$$p/ 2>&1); status=$$?; printf "%s\n" "$$out"; test $$status -eq 0 || exit $$status; printf "%s\n" "$$out" | grep -q "^--- PASS: $$t " || { echo "make memtest stops: $$t did not run and pass"; exit 1; }; done'

## stress: run the tests matching TESTS in PKGS COUNT times under -race, in the build container
# Repeat tests here and not with plain go test on the host: a test whose guard a plant has broken runs with the
# reach of wherever it runs, and the container limits that to the container.
# Example: make stress PKGS=./pkg/bundle TESTS=TestParse. Make expands TESTS first, so write an anchor as $$ (TESTS='^TestA$$').
# TESTFLAGS adds go test flags, for example TESTFLAGS='-json -short' to time each test of a package under t0's -short.
PKGS ?= ./...
TESTS ?= .
COUNT ?= 100
TESTFLAGS ?=
stress: | download
	$(RUN) go test -race $(TESTFLAGS) -count=$(COUNT) -run '$(TESTS)' $(PKGS)

## fuzz: run every Fuzz function in the module for FUZZTIME each
# go test -fuzz matches one target per run, so this lists the targets of each package and runs them one by one. A
# failed listing stops the run, so a package that does not compile cannot pass by having no targets. The seed corpus
# in each package's testdata/fuzz also runs in `make test`. The tree is read-only in the image, and Go only reports a
# fuzz crash after it has written the input to testdata/fuzz, so fuzzing runs in a copy of the tree under /tmp. On a
# failure the new inputs are printed, to be added to testdata/fuzz by hand as regression seeds.
# The fuzz cache is emptied first. go test -fuzz keeps every input that found new coverage in $GOCACHE/fuzz, and on a
# developer machine that is the gocache volume, which lives between runs, so the generated corpus would grow without
# bound. Each run then starts from the checked-in seeds, as it does on a fresh CI VM.
fuzz: | download
	$(RUN) sh -c 'set -e; go clean -fuzzcache; mkdir /tmp/fuzz-src; tar -C /src --exclude=./.git -cf /tmp/fuzz-src.tar .; tar -C /tmp/fuzz-src -xf /tmp/fuzz-src.tar; touch /tmp/fuzz-start; cd /tmp/fuzz-src; for pkg in $$(go list ./...); do names=$$(go test -list "^Fuzz" $$pkg) || exit 1; for f in $$(echo "$$names" | grep "^Fuzz" || true); do echo "fuzz $$pkg $$f for $(FUZZTIME)"; if ! go test -run "^$$" -fuzz "^$$f$$" -fuzztime $(FUZZTIME) $$pkg; then echo "new fuzz inputs:"; find . -path "*/testdata/fuzz/*" -type f -newer /tmp/fuzz-start -print -exec cat {} \;; exit 1; fi; done; done'

## difffuzz: fuzz the Go parsers against the Rust decoder for FUZZTIME per target, and fail on any input they judge differently
# The targets are in internal/difffuzz behind the difffuzz build tag, so `make test` and `make fuzz` never run them and
# t0 does not change. The Rust entry (decode/crates/tlmaccess-decode-diff) is built once, in release mode like the
# library that the apps ship, and the targets find it through TLA_DIFFUZZ_DECODE. Each target runs even when an earlier
# one failed, so that 1 finding doesn't hide another, and the run fails at the end. The tree is read-only in the image,
# so the fuzz runs in a copy under /tmp as `make fuzz` does, and Go writes a failing input to the copy's
# internal/difffuzz/testdata/fuzz/<target>/ in its corpus-file form. The run prints those files, because the copy goes
# with the container: a finding is filed with the input and both verdicts (testvectors/README.md, "Findings from the
# differential fuzz"). The fuzz cache is emptied first, for the reason given at `make fuzz`.
DIFFFUZZ_PKG := ./internal/difffuzz
difffuzz: | download
	$(RUN) sh -c 'set -e; cargo build --locked --release --manifest-path decode/Cargo.toml --package tlmaccess-decode-diff; export TLA_DIFFUZZ_DECODE=$$CARGO_TARGET_DIR/release/tlmaccess-decode-diff; go clean -fuzzcache; mkdir /tmp/fuzz-src; tar -C /src --exclude=./.git -cf /tmp/fuzz-src.tar .; tar -C /tmp/fuzz-src -xf /tmp/fuzz-src.tar; touch /tmp/fuzz-start; cd /tmp/fuzz-src; names=$$(go test -tags difffuzz -list "^Fuzz" $(DIFFFUZZ_PKG)) || exit 1; targets=$$(echo "$$names" | grep "^Fuzz") || { echo "no difffuzz target"; exit 1; }; failed=; for f in $$targets; do echo "difffuzz $$f for $(FUZZTIME)"; go test -tags difffuzz -run "^$$" -fuzz "^$$f$$" -fuzztime $(FUZZTIME) $(DIFFFUZZ_PKG) || failed=1; done; if [ -n "$$failed" ]; then echo "new fuzz inputs:"; find . -path "*/testdata/fuzz/*" -type f -newer /tmp/fuzz-start -print -exec cat {} \;; exit 1; fi'

## cross: build every package for each platform, cmd/tilism for the Mac, then the cgo archive for linux/amd64
# The image's gcc targets its own architecture, so on an arm64 host the archive build needs the amd64 cross compiler
# that ci/install-tools.sh installs. The command is unchanged on amd64.
cross: | download
	$(RUN) sh -c 'for p in $(PLATFORMS); do echo "build $$p"; CGO_ENABLED=0 GOOS=$${p%/*} GOARCH=$${p#*/} go build ./... || exit 1; done'
	$(RUN) sh -c 'for p in $(CLI_PLATFORMS); do echo "build cmd/tilism $$p"; CGO_ENABLED=0 GOOS=$${p%/*} GOARCH=$${p#*/} go build -o /dev/null ./cmd/tilism/... || exit 1; done'
	$(RUN) sh -c 'if [ "$$(go env GOARCH)" = amd64 ]; then cc=; else cc=CC=x86_64-linux-gnu-gcc; fi; exec env CGO_ENABLED=1 $$cc GOOS=linux GOARCH=amd64 go build -tags archive -buildmode=c-archive -o /tmp/tilism.a ./cmd/tilism'

vuln: | download
	$(RUN_DOWNLOAD) govulncheck ./...

## licences: list the licence of every module in the build graph; fail on GPL, LGPL, AGPL or an unidentified licence
# The checker is its own module (ci/licences), so it is tidied, linted and tested here before it runs.
licences: | download
	$(RUN) sh -c 'cd ci/licences && go mod tidy -diff && go mod verify && golangci-lint run ./... && go test -race -count=1 ./... && go run . -root ../.. $(PLATFORMS)'

## decode: format, clippy and test the Rust workspace in decode/ offline, run the Swift test, then cargo-deny the dependencies of the library and of the binding generator
# ci/decode.sh runs the 3 offline checks, and decode-swift the Swift test through the built library. cargo deny runs in
# the download service like govulncheck, because its advisory database is live, so a new advisory can turn an unrelated
# PR red; that is intended. It runs no code from the tree. It also checks licences, duplicate versions and sources
# against decode/deny.toml, and the generator, which is a workspace of its own, against decode/tools/bindgen/deny.toml.
decode: decode-swift | download
	$(RUN) ci/decode.sh
	$(RUN_DOWNLOAD) sh -c 'cd decode && cargo deny --locked check && cd tools/bindgen && cargo deny --locked check'

## decode-swift: write the Swift bindings of the library and run the Swift test that decodes a key check through it
# The build service builds the library and the generator and writes the bindings, with the library they were generated
# from, into the cargo volume. The swift service then reads that volume and compiles and runs the test, with the build
# service's isolation: no network, a read-only tree. The generated Swift is a build output and is not committed, so the
# app's build runs decode/darwin.sh, which writes the bindings from the libraries it ships.
decode-swift: | download
	$(RUN) sh -c 'rm -rf $(SWIFT_OUT) && decode/bindings.sh $(SWIFT_OUT)'
	$(RUN_SWIFT) decode/swift-test.sh $(SWIFT_OUT)

## cache-isolation: fail if the build service can write the module cache, or the write service sees a cache the build service writes
# ci/cache-isolation.sh starts both services itself, so it runs on the host like decode-cargo-home.
cache-isolation: | download
	PROJECT=$(PROJECT) ci/cache-isolation.sh

## decode-cargo-home: fail if a cargo config planted from the build service runs in the services with a network or a writable tree
# ci/cargo-home.sh starts those services itself, so like vectors it runs on the host, and t0 runs it there.
decode-cargo-home: | download
	PROJECT=$(PROJECT) BUILD="$(BUILD)" ci/cargo-home.sh

## anyuid: run pkg/sshsig's tests as uid 1501, so the build image keeps working for a caller whose uid is not 1000
# ssh-keygen refuses a uid with no passwd entry, and every other check runs as the caller, which in CI is usually 1000.
# The build cache volume belongs to the caller, so this uses a fresh one in /tmp.
ANYUID := 1501
anyuid: | download
	HOST_UID=$(ANYUID) HOST_GID=$(ANYUID) docker compose -p $(PROJECT) -f ci/compose.yaml run $(BUILD) --rm -e GOCACHE=/tmp/gocache \
		build sh -c 'test "$$(id -u)" = $(ANYUID) && go test -count=1 ./pkg/sshsig/...'

## proto: lint the schema, check it against the base branch, and check the generated Go is current
# The checks live in ci/proto.sh. BUF_BASE overrides the base ref buf breaking compares with.
proto: | download
	$(RUN) sh -c 'ci/proto.sh lint && ci/proto.sh breaking && ci/proto.sh generated'

## generate: rewrite pkg/proto from proto/ (with fmt, get and shell-write, the targets that write the tree)
# It runs only buf and the 2 protoc plugins, which the image holds, with a template that ci/proto.sh holds, and that
# script refuses a buf.yaml that names plugins, so no code from the tree or its dependencies runs in a container that
# can write the tree.
generate: | shared-volumes
	$(RUN_WRITE) ci/proto.sh generate

## fmt: rewrite files to the configured formatters (with generate, shell-write and get, the only targets that write the tree)
fmt: | shared-volumes
	$(RUN_WRITE) golangci-lint fmt ./...
	$(RUN_WRITE) sh -c 'cd decode && cargo fmt && cd tools/bindgen && cargo fmt'

image:
	$(COMPOSE) build build

shell: | download
	$(RUN) bash

## shell-write: a shell that can write the tree, offline, for hand edits that make fmt doesn't cover. Don't run tests
## or builds in it: code they run could edit the Makefile, which is what the read-only mount prevents. Generators run
## only through `make generate`.
shell-write: | shared-volumes
	$(RUN_WRITE) bash

## vectors: add the cases the shared corpus lacks, with the real ssh-keygen of each pinned OpenSSH version
# Unlike the targets above it runs on the host and needs Go and Docker there, because it starts the containers of
# testvectors/gen/compose.yaml, which the build image cannot do and must not be able to. It never runs in CI, whose
# t0 runs the harnesses on the checked-in corpus. Rerunning it on a complete corpus changes nothing.
vectors:
	go run ./testvectors/gen

## get: change a dependency of the module in MODDIR (default the root; also ci/lint or ci/licences) and tidy it, as
## in make get ARGS=example.com/mod@v1.2.3 MODDIR=ci/lint
MODDIR ?= .
get: | shared-volumes
	$(RUN_GET) sh -c 'cd $(MODDIR) && go get $(ARGS) && go mod tidy'

## decode-cargo: run a cargo command that changes decode/'s dependencies or Cargo.lock, as in make decode-cargo ARGS='update -p sha2'
# It runs in the get service, which has a network and can write the tree, so use it for commands that run no project code
# (add, update, generate-lockfile), never for build or test.
decode-cargo: | shared-volumes
	$(RUN_GET) sh -c 'cd decode && cargo $(ARGS)'
