"""PyInstaller entry point (absolute import so the package resolves inside the bundle)."""
import multiprocessing

from aegis.main import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
