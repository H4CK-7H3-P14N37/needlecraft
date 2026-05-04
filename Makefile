install:
	pip install .
	exercism install-deps

dev:
	pip install -e .

clean:
	pip uninstall -y needlecraft || true
	rm -f /usr/local/bin/exercism /usr/local/bin/salvare
