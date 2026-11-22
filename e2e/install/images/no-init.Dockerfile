# The image of sysvinit.Dockerfile with a process that is not an init as PID 1, so that /sbin/init is installed and is not what
# runs. It builds from the tag that lab gives that image, which the test builds first.
FROM tilism-e2e/install-sysvinit:latest
CMD ["sleep", "infinity"]
