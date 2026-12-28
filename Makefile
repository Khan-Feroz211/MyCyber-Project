# MyCyber DLP - Makefile
# Requires: Docker, Docker Compose

.PHONY: up down build logs logs-backend shell-backend shell-db reset prod-up prod-down monitoring-up monitoring-down mlflow grafana prometheus logs-mlflow logs-prometheus logs-grafana test

up:
	docker-compose up -d

down:
	docker-compose down

build:
	docker-compose build --no-cache

logs:
	docker-compose logs -f

logs-backend:
	docker-compose logs -f backend

shell-backend:
	docker-compose exec backend /bin/bash

shell-db:
	docker-compose exec postgres psql \
	  -U postgres \
	  -d mycyber_dlp

reset:
	docker-compose down -v
	docker-compose up -d --build

prod-up:
	docker-compose -f docker-compose.prod.yml up -d

prod-down:
	docker-compose -f docker-compose.prod.yml down

monitoring-up:
	docker-compose up -d mlflow prometheus grafana

monitoring-down:
	docker-compose stop mlflow prometheus grafana

mlflow:
	@echo "Opening MLflow at http://localhost:5001"
	@echo "Open http://localhost:5001"

grafana:
	@echo "Opening Grafana at http://localhost:3001"
	@echo "Open http://localhost:3001"

prometheus:
	@echo "Opening Prometheus at http://localhost:9090"
	@echo "Open http://localhost:9090"

logs-mlflow:
	docker-compose logs -f mlflow

logs-prometheus:
	docker-compose logs -f prometheus

logs-grafana:
	docker-compose logs -f grafana

test:
	cd backend_django && python manage.py test --settings=mycyber.settings.test
