"""INT-02 part 5: the intel feed's producer.

`build` turns the sources (KEV, OSV, the GitHub Advisory Database, the package content index, EPSS) into a manifest and
content-addressed blobs, `sign` writes the minisign-compatible signature of the manifest, `bundle` zips one package for
the application's upload form. The format is docs/intel-feed-format.md; how to run it is README.md.

INT-03 part 1: `licence` wraps a signed `licence.json` into the licence file a customer receives, takes one apart and
checks one (docs/intel-licence-format.md).
"""
