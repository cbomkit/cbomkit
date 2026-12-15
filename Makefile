# local-only: never query GitHub for the latest release; images are built locally and tagged with this
VERSION ?= local
# set engine to use for build and compose, default to docker
ENGINE ?= docker

# build the backend
build-backend:
	./mvnw clean package

.PHONY: check-db-migrations
check-db-migrations:
	./mvnw -Dtest=FlywayMigrationTest,ScanResultLanguagePersistenceTest test

# build the container image for the backend
build-backend-image: build-backend
	$(ENGINE) build \
		-t cbomkit:${VERSION} \
		-f src/main/docker/Dockerfile.jvm \
		. \
		--load

# build the container image for the frontend
build-frontend-image:
	$(ENGINE) build \
		-t cbomkit-frontend:${VERSION} \
		-f frontend/docker/Dockerfile \
		./frontend \
		--load

# run the dev setup using docker/podman compose
dev:
	@[ -f .env.development ] || (echo "ERROR: .env.development not found. Copy .env.development.example to .env.development and fill in your values." && exit 1)
	CBOMKIT_VERSION=${VERSION} $(ENGINE)-compose --env-file .env.development --profile dev up -d

dev-backend:
	@[ -f .env.development ] || (echo "ERROR: .env.development not found. Copy .env.development.example to .env.development and fill in your values." && exit 1)
	CBOMKIT_VERSION=${VERSION} $(ENGINE)-compose --env-file .env.development --profile dev-backend up -d

dev-frontend:
	@[ -f .env.development ] || (echo "ERROR: .env.development not found. Copy .env.development.example to .env.development and fill in your values." && exit 1)
	CBOMKIT_VERSION=${VERSION} $(ENGINE)-compose --env-file .env.development --profile dev-frontend up

# run the prod setup using $(ENGINE) compose
production:
	@[ -f .env.production ] || (echo "ERROR: .env.production not found. Copy .env.production.example to .env.production and fill in your values." && exit 1)
	CBOMKIT_VERSION=${VERSION} $(ENGINE)-compose --env-file .env.production --profile prod up

coeus:
	@[ -f .env.development ] || (echo "ERROR: .env.development not found. Copy .env.development.example to .env.development and fill in your values." && exit 1)
	CBOMKIT_VERSION=${VERSION} CBOMKIT_VIEWER=true $(ENGINE)-compose --env-file .env.development --profile viewer up

ext-compliance:
	@[ -f .env.development ] || (echo "ERROR: .env.development not found. Copy .env.development.example to .env.development and fill in your values." && exit 1)
	CBOMKIT_VERSION=${VERSION} $(ENGINE)-compose --env-file .env.development --profile ext-compliance up
