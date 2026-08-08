"""grantguard — prove a Postgres role cannot perform the writes it must not.

A prompt that says "never change the owner or the due date" is a request. A grant
that cannot express those columns is a fact. This reads the facts.
"""

__version__ = "0.1.0"

__all__ = ["__version__"]
