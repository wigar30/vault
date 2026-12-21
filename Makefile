.PHONY: db-up db-down db-psql proto-lint proto-gen be-build be-test fe-dev fe-build fe-test

db-up:
	docker compose up -d

db-down:
	docker compose down

db-psql:
	docker compose exec postgres psql -U $${POSTGRES_USER:-vault} -d $${POSTGRES_DB:-vault}

proto-lint:
	PATH="$$(go env GOPATH)/bin:$$PATH" buf lint

proto-gen:
	PATH="$$(go env GOPATH)/bin:$$PATH" buf generate

be-build:
	cd backend && go build -buildvcs=false ./...

be-test:
	cd backend && go test ./...

fe-dev:
	cd frontend && pnpm dev

fe-build:
	cd frontend && pnpm build

fe-test:
	cd frontend && pnpm test:unit
