"""Plain-language explanations of device findings (AI layer, part A3).

The server explains each finding and lists fixes from its details only: the rule, severity, a
kind of folder and file, and which AI tools reach it. No file text, secret value, file name or
full path is used, because the server never has the first two and the last two stay out by
design. Explanations come from a hosted model when one is set up (EXPLAIN_PROVIDER) and from
built-in wording otherwise, so the feature works without any model.
"""
