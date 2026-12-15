#!/usr/bin/perl -ps
# GCC emits line-zero markers for preprocessor bookkeeping. NASM cannot
# represent the resulting negative line number; the next real marker resets it.
if (/^# 0+ "/) {
    $_ = "";
} else {
    s/^# (\d+) "(.*)".*/my $f = $2 eq "<stdin>" ? $stdin : $2; "%line ".($1-1)."+1 $f"/e;
}
