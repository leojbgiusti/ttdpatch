#!/usr/bin/perl -w
# Restore TTDPatch's custom relocation operands after PE auto-import linking.
# The linker map is still the source of the runtime relocation table; this
# only restores the addends in the uncompressed .ptext bytes.
use strict;
use File::Spec;

@ARGV >= 4 or die "Usage: $0 reloc.c link.map raw-ptext object...\n";
my ($defs, $map, $payload, @objects) = @ARGV;

sub readbytes {
    my ($name) = @_;
    open my $fh, '<:raw', $name or die "$name: $!\n";
    local $/;
    my $data = <$fh>;
    close $fh or die "$name: $!\n";
    return defined $data ? $data : '';
}
sub bounds {
    my ($data, $off, $size, $where) = @_;
    die "$where: invalid file bounds\n"
        if $off < 0 || $size < 0 || $off > length($data)
        || $size > length($data) - $off;
}
sub pathkey { File::Spec->canonpath($_[0]) }

my @target_names = readbytes($defs) =~ /^\s*RELOC\((\w+)\)/mg;
my %targets = map { ("_$_", 1) } @target_names;
die "$defs: no TTDPatch relocation definitions\n" unless $targets{_ttdvar_base};

# Locate each input section in the original linked .ptext, and require
# the complete set of linker-generated __fu markers to agree with COFF.
my (%files, %loaded, %sections, %markers, %marker_names);
for my $object (@objects) {
    my $key = pathkey($object);
    die "Duplicate object $object\n" if exists $files{$key};
    $files{$key} = $object;
}
my ($base, $map_size, $start, $end, $in_ptext);
for my $line (split /\n/, readbytes($map)) {
    $line =~ s/\r$//;
    if ($line =~ /^\.ptext\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s*$/i) {
        die "$map: duplicate .ptext\n" if defined $base;
        ($base, $map_size, $in_ptext) = (hex($1), hex($2), 1);
        next;
    }
    $in_ptext = 0 if $line =~ /^\.[^\s]+\s/;
    if ($line =~ /^LOAD\s+(\S+\.wpo)\s*$/) {
        my $key = pathkey($1);
        die "$map: unexpected or duplicate object $key\n"
            if !exists $files{$key} || $loaded{$key}++;
    }
    if ($line =~ /^\s+(0x[0-9a-f]+)\s+(_+fu\d+_([A-Za-z0-9_]+))\s*$/i) {
        my ($addr, $name, $symbol) = (hex($1), $2, $3);
        die "$map: unexpected or duplicate relocation marker $name\n"
            if !$in_ptext || !$targets{$symbol} || exists $markers{$addr}
            || $marker_names{$name}++;
        $markers{$addr} = $symbol;
    }
    next unless $in_ptext;
    if ($line =~ /^\s+(0x[0-9a-f]+)\s+__ptext_(start|end)\s*=\s*\.\s*$/i) {
        if ($2 eq 'start') {
            die "$map: duplicate __ptext_start\n" if defined $start;
            $start = hex($1);
        } else {
            die "$map: duplicate __ptext_end\n" if defined $end;
            $end = hex($1);
        }
    }
    if ($line =~ /^\s+(\.[\w.\$]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S+\.wpo)\s*$/i) {
        my ($section, $addr, $size, $key) = ($1, hex($2), hex($3), pathkey($4));
        die "$map: unexpected object $key\n" unless exists $files{$key};
        # Zero-sized sections have no initialized relocation operands.
        next unless $size;
        die "$map: duplicate section $key:$section\n" if exists $sections{$key}{$section};
        $sections{$key}{$section} = [$addr, $size];
    }
}
die "$map: incomplete .ptext layout\n"
    unless defined($base) && defined($start) && defined($end)
        && $start == $base + 8 && $end >= $start && $end - $base <= $map_size;
die "$map: no relocation markers\n" unless keys %markers;
for my $key (keys %files) {
    die "$map: missing LOAD for $key\n" unless $loaded{$key};
}

my $raw = readbytes($payload);
die "$payload: size disagrees with .ptext map\n" unless length($raw) == $end - $base;
my ($total, $initialized) = unpack('V2', substr($raw, 0, 8));
die "$payload: invalid TTDPatch size header\n"
    unless $initialized == $end - $start && $total >= $initialized;

# Standard 32-bit i386 COFF objects store the addend at the relocation
# location, not in the relocation table. Handle COFF long symbol/section
# names and auxiliary symbol entries without depending on objdump text.
sub read_coff {
    my ($object, $key, $expected) = @_;
    my $data = readbytes($object);
    bounds($data, 0, 20, $object);
    my ($machine, $nsec, undef, $symoff, $nsym, $optlen) =
        unpack('v2V3v2', substr($data, 0, 20));
    die "$object: not a standard i386 COFF object\n"
        unless $machine == 0x14c && !$optlen;
    bounds($data, 20, 40 * $nsec, $object);
    bounds($data, $symoff, 18 * $nsym, $object);
    my $stroff = $symoff + 18 * $nsym;
    my $longname = sub {
        my ($offset) = @_;
        bounds($data, $stroff, 4, "$object string table");
        my $size = unpack('V', substr($data, $stroff, 4));
        bounds($data, $stroff, $size, "$object string table");
        die "$object: invalid COFF string offset\n" if $offset < 4 || $offset >= $size;
        my $nul = index($data, "\0", $stroff + $offset);
        die "$object: unterminated COFF string\n" if $nul < 0 || $nul >= $stroff + $size;
        return substr($data, $stroff + $offset, $nul - $stroff - $offset);
    };
    my %symbols;
    for (my $i = 0; $i < $nsym;) {
        my $off = $symoff + 18 * $i;
        my $name = substr($data, $off, 8);
        if (substr($name, 0, 4) eq "\0" x 4) {
            $name = $longname->(unpack('V', substr($name, 4, 4)));
        } else {
            $name =~ s/\0.*//s;
        }
        my $section = unpack('v', substr($data, $off + 12, 2));
        $symbols{$i} = [$name, $section];
        $i += 1 + ord(substr($data, $off + 17, 1));
        die "$object: invalid COFF auxiliary entries\n" if $i > $nsym;
    }
    for my $i (0 .. $nsec - 1) {
        my $off = 20 + 40 * $i;
        my $name = substr($data, $off, 8);
        $name =~ s/\0.*//s;
        $name = $longname->($1) if $name =~ m{^/(\d+)$};
        my (undef, $vaddr, $size, $rawoff, $reloff, undef, $nrel, undef, $flags) =
            unpack('V6v2V', substr($data, $off + 8, 32));
        die "$object:$name: extended COFF relocation table not supported\n"
            if $flags & 0x01000000;
        bounds($data, $reloff, 10 * $nrel, "$object:$name relocation table");
        for my $j (0 .. $nrel - 1) {
            my ($addr, $symidx, $kind) =
                unpack('V2v', substr($data, $reloff + 10 * $j, 10));
            my $symbol = $symbols{$symidx}
                or die "$object:$name: invalid COFF symbol index $symidx\n";
            my ($target, $symsec) = @$symbol;
            next unless $targets{$target};
            my $rel = $addr - $vaddr;
            my $where = "$object:$name+" . sprintf('%#x', $rel);
            die "$where: invalid custom relocation (type $kind, symbol section $symsec)\n"
                unless $kind == 6 && !$symsec; # i386 DIR32, undefined external
            die "$where: invalid COFF operand offset\n"
                unless $rawoff && $rel >= 0 && $rel + 4 <= $size;
            bounds($data, $rawoff + $rel, 4, $where);
            my $section = $sections{$key}{$name}
                or die "$where: input section missing from linked .ptext\n";
            my ($linked, $linked_size) = @$section;
            die "$where: operand outside linked input section\n" if $rel + 4 > $linked_size;
            my $site = $linked + $rel;
            die "$where: relocation outside initialized patch data\n"
                if $site < $start || $site + 4 > $end;
            die "$where: no matching linker marker for $target\n"
                unless exists $markers{$site} && $markers{$site} eq $target;
            die "$where: duplicate COFF relocation at " . sprintf('%#x', $site) . "\n"
                if exists $expected->{$site};
            my $addend = unpack('V', substr($data, $rawoff + $rel, 4));
            # TTDPatch's special symbol base is 0x80000000, i.e. adding
            # this base modulo 2^32 toggles the high bit of the addend.
            $expected->{$site} = $addend ^ 0x80000000;
        }
    }
}

my %expected;
for my $key (sort keys %files) {
    read_coff($files{$key}, $key, \%expected);
}
for my $site (keys %markers) {
    die "$map: marker without matching COFF relocation at " . sprintf('%#x', $site) . "\n"
        unless exists $expected{$site};
}

# A legacy linker may already have produced the correct operand. The modern
# linker observed in this project replaces these operands with zero. Refuse
# other values, overlapping operands, or a mismatch between map and objects.
my ($corrected, $last) = (0, $start - 4);
for my $site (sort { $a <=> $b } keys %expected) {
    die "Overlapping relocation at " . sprintf('%#x', $site) . "\n" if $site < $last + 4;
    $last = $site;
    my $offset = $site - $base;
    my $old = unpack('V', substr($raw, $offset, 4));
    my $want = $expected{$site};
    next if $old == $want;
    die sprintf("Unexpected linked operand at %#x: %#010x, expected %#010x or zero\n",
        $site, $old, $want) if $old;
    substr($raw, $offset, 4, pack('V', $want));
    ++$corrected;
}
# Don't touch the input file until every check has passed.
if ($corrected) {
    open my $fh, '>:raw', $payload or die "$payload: $!\n";
    print {$fh} $raw or die "$payload: $!\n";
    close $fh or die "$payload: $!\n";
}
printf "Custom relocations: %d verified, %d restored (%d already correct).\n",
    scalar(keys %expected), $corrected, scalar(keys %expected) - $corrected;
