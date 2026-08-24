"""Ensures the project root is on sys.path so tests can `import config`,
`from models.schemas import ...`, etc. regardless of how pytest is invoked."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
