# _BLANK_QUERY_VALUES keeps every parameter name and drops what follows its first "=".
# A part with no name/value split (no "=", or only "=" after the name) is sent empty.
# Path parameters (;name=value) follow the same rules.
source [file join [file dirname [info script]] fp_harness.tcl]

foreach {in want what} {
    /p?a=1&b&c=2     /p?a=&&c=     "values are blanked, a bare part is emptied"
    /p?a=1&b=2       /p?a=&b=      "a real name=value keeps its ="
    /reset?3f9a1c7e5b2d4a60 /reset? "a bare part is sent empty"
    /p?7f3a9c&id=42  /p?&id=       "a bare part and a value"
    /dl?dG9rZW4=     /dl?          "base64 padding is a bare part"
    /p?abc==         /p?           "double padding is a bare part"
    /p?a=            /p?           "an empty value is a bare part"
    /p?=x            /p?=          "an empty name keeps its ="
    /p?&&            /p?&&         "empty parts keep the separators"
    /p?a==b          /p?a=         "=b is a value, not padding"
    /p?a=%3D         /p?a=         "percent-encoded padding is a value"
    /app;jsessionid=8F2A1C9E?x=1 /app;jsessionid=?x= "a path parameter value is blanked"
    /app;jsessionid=8F2A?7f3a9c&id=42 /app;jsessionid=?&id= "path and query together"
    /app;tok3n/page  /app;/page    "a bare path parameter is emptied"
    /a;x=1/b;y=2?q=3 /a;x=/b;y=?q= "two segments with parameters"
    /a;x=1;y=2;z     /a;x=;y=;     "several parameters in one segment"
    /a;/b;           /a;/b;        "a ; with nothing after it"
    /a/b;x==        /a/b;         "padding in a path parameter"
    /a;x=1           /a;x=         "path parameters without a query"
    /p               /p            "no query: unchanged"
    /p?              /p?           "an empty query: unchanged"
    /p?a==1          /p?a=         "only the first = counts"
    /p?a=1&&b=2      /p?a=&&b=     "an empty part stays"
    /p?a=1;b=2       /p?a=         "a semicolon in the query is not a separator"
    /p?a=1#f         /p?a=         "a fragment is part of the value"
    /reset/tok3n?id=9f2c&next=%2Fhome /reset/tok3n?id=&next= "the path is untouched"
} {
    set got [_BLANK_QUERY_VALUES $in]
    assert {$got eq $want} "$what: $in gave $got"
}
finish
