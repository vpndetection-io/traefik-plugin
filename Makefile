YAEGI = v0.16.3
HERE = .gopath/src/github.com/vpndetection-io/traefik-plugin

.PHONY: test yaegi e2e

test:
	go vet ./...
	go test -race ./...

# As Traefik runs the plugin, interpreted rather than compiled. The interpreter finds a package by its place in a GOPATH.
yaegi:
	mkdir -p $(dir $(HERE))
	ln -sfn ../../../.. $(HERE)
	GOBIN=$(CURDIR)/.gopath/bin go install github.com/traefik/yaegi/cmd/yaegi@$(YAEGI)
	cd $(HERE) && GO111MODULE=off GOPATH=$(CURDIR)/.gopath $(CURDIR)/.gopath/bin/yaegi test -v .

e2e:
	bash scripts/e2e.sh
