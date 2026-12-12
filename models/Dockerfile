# ProVerif from opam, the distribution channel that the ProVerif authors document
# (https://bblanche.gitlabpages.inria.fr/proverif/). Build with
#   docker build -t tlmaccess-proverif models
# and run a model with
#   docker run --rm -v "$PWD/models:/m:ro" tlmaccess-proverif proverif /m/proverif/hostjoin.pv
FROM ocaml/opam:debian-12-ocaml-5.2@sha256:5b099c0ba34dd29231c6f5039c621bfb9def535f59b862a2557e62c60fa860fb
RUN opam update -y && opam install -y proverif && opam clean -a
ENV PATH=/home/opam/.opam/5.2/bin:$PATH
WORKDIR /m
