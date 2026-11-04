"""Canary format, generation and the leak detector (M2.1).

``format``: SVN- + 16-char Crockford base32 random body + check symbol (alphanumeric for
generated canaries). ``detect``: matches the body across many decoded views, with caps that
make an unbounded response INCOMPLETE, never CLEAN (ARCHITECTURE §5.5, T20).
"""
