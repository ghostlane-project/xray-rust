- Large geosite and geoip lists load about five times sooner: the largest
  public one, 1.8 million names, in 100 ms on a machine where it took 480 ms.
  A `.dat` file is indexed by the code each entry begins with, where Xray-core
  looks for it too, and no longer by reading every record in it, so damage in
  one entry does not keep the others from loading. An entry that begins with
  one code and names another further on is refused.
