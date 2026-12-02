# YYYY-MM-DDTHH:MM:SSZ of an epoch (civil-from-days; clock is stubbed in the tests).
proc utc_text {epoch} {
    set days [expr { $epoch / 86400 }]
    set rem  [expr { $epoch % 86400 }]
    set z [expr { $days + 719468 }]
    set era [expr { $z / 146097 }]
    set doe [expr { $z - $era * 146097 }]
    set yoe [expr { ($doe - $doe / 1460 + $doe / 36524 - $doe / 146096) / 365 }]
    set doy [expr { $doe - (365 * $yoe + $yoe / 4 - $yoe / 100) }]
    set mp  [expr { (5 * $doy + 2) / 153 }]
    set d   [expr { $doy - (153 * $mp + 2) / 5 + 1 }]
    set m   [expr { $mp < 10 ? $mp + 3 : $mp - 9 }]
    set y   [expr { $yoe + $era * 400 + ($m <= 2) }]
    return [format %04d-%02d-%02dT%02d:%02d:%02dZ $y $m $d \
        [expr { $rem / 3600 }] [expr { $rem % 3600 / 60 }] [expr { $rem % 60 }]]
}
