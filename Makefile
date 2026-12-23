.PHONY: up test

up:
	docker compose up --build

test:
	python -m pytest -q