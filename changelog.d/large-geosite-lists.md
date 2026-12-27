- The largest public geosite lists (1.8 million names) now load, in about 15 MB
  held and at the peak: an entry is read in pieces, and 65,536 names or more of
  one kind are kept as keyed hashes. A geosite entry may hold 4,000,000 names,
  and a configuration 4,000,000 names held as hashes beside its 500,000 domain
  matchers, 5,250,000 matchers in all.
