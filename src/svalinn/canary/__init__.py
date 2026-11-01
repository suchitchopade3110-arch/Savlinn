"""Canary generation and leak detector (M2.1).

Format: SVN- + 16-char Crockford base32 random body + 1 check char. Matching is
on the random body + check char across 15+ decoded views (ARCHITECTURE §5.5).
"""
