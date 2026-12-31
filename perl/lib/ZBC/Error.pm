# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package ZBC::Error;
# An error that carries its exit code; die with it, catch it with eval. `extra` is merged into the JSON error object.
use strict; use warnings;
use JSON::PP ();
use overload '""' => sub { $_[0]->{message} }, fallback => 1;

sub new { my ($class, $code, $message, %extra) = @_; return bless { code => $code, message => $message, extra => \%extra }, $class; }
sub code    { $_[0]->{code} }
sub message { $_[0]->{message} }
sub extra   { $_[0]->{extra} }

sub to_json {
    my ($self) = @_;
    require ZBC::ExitCode;
    return { success => JSON::PP::false, error => $self->{message}, exit_code => 0 + $self->{code},
             error_class => ZBC::ExitCode::error_class($self->{code}), %{ $self->{extra} } };
}

# The words of whatever was died with: a ZBC::Error, another error object, or a text (the place Perl adds is cut off).
sub text {
    my ($e) = @_;
    return $e->message if ref $e && eval { $e->can('message') };
    $e = "$e"; $e =~ s/ at \S+ line [0-9]+\.?\n?\z//s; $e =~ s/\n\z//;
    return $e;
}

# What was typed for this run (the command line, the text of --json-input, the values of the environment the tool reads) and may be
# a key (cli-contract.md 4): 48 or more hex characters in a row, wherever they stand; or a whole value of 60 to 130 bytes that is
# hex but for one or two of them, a key with a slip or with its 0x. No error and no progress line repeats such a value: it may be a
# key given one place too far, and whoever runs a tool as a child process logs its error. A hash the tool or a node names stays.
use constant HEX_RUN => 48;
my $MARKS = q{"'=:,;/@?&()[]{}<>|};   # what an option or a JSON text puts around a value
my (@typed, @whole);                  # runs of hex characters; whole values that are hex but for one or two bytes; lower case

# A whole value of 60 to 130 bytes of which one or two are no hex character (a character of several bytes counts by its bytes).
sub hex_but_for_two {
    my ($value) = @_;
    my $len = length $value;
    return 0 unless $len >= 60 && $len <= 130;
    my $other = () = $value =~ /[^0-9a-fA-F]/g;
    return $other >= 1 && $other <= 2 ? 1 : 0;
}

# The length of the longest run of 48 or more hex characters in a text; 0 when it holds none.
sub longest_hex_run {
    my ($text) = @_;
    my $most = 0;
    while ($text =~ /([0-9a-fA-F]{48,})/g) { $most = length $1 if length $1 > $most; }
    return $most;
}

# One of the two limits holds for this value.
sub may_be_a_key { my ($value) = @_; return $value =~ /[0-9a-fA-F]{48,}/ || hex_but_for_two($value) ? 1 : 0; }

sub _note_whole { my ($part) = @_; push @whole, lc $part if hex_but_for_two($part); }

sub note_typed {
    for my $text (@_) {
        next unless defined $text;
        push @typed, map { lc } $text =~ /([0-9a-fA-F]{48,})/g;
        # the value as a whole, without the dashes of an option's name, and each part of it between the marks: once with white
        # space as a mark too, once without (a key pasted as a wrapped line is one part)
        _note_whole($text);
        if ($text =~ /\A-+(.+)\z/s) { _note_whole($1); }
        for my $marks ($MARKS . " \t\r\n", $MARKS) {
            my @parts = split /[\Q$marks\E]/, $text, -1;
            if (@parts > 1) { _note_whole($_) for @parts; }
        }
    }
    return;
}

sub forget_typed { @typed = (); @whole = (); return; }

# `text` with every typed value that may be a key named, not shown: a whole value that is hex but for one or two characters, and
# every run of 48 or more hex characters that was typed (or holds, or is held by, one that was).
sub without_typed_keys {
    my ($text) = @_;
    return $text unless defined $text && (@typed || @whole);
    for my $whole (@whole) {
        my $named = sprintf '<%d characters, not repeated: they may be a key>', length $whole;
        $text =~ s/\Q$whole\E/$named/gi;
    }
    $text =~ s{([0-9a-fA-F]{48,})}{
        my $run = lc $1;
        (grep { index($_, $run) >= 0 || index($run, $_) >= 0 } @typed) ? sprintf('<%d hex characters, not repeated: they may be a key>', length $run) : $1
    }ge;
    return $text;
}

1;
