<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * spec/commands.md 4.1: the QR texts of new vouchers, written before anything is signed, owner-only, as <path>.unconfirmed;
 * the node's answer names the file. It is never overwritten and, once a transaction was signed, never removed.
 * $final and $path are the names as they were given, for the answer; the disk is asked through Files::local, so that a
 * name that looks like a URL (ftp://host/x) is a path of this machine and no host is ever contacted.
 */
final class VoucherFile
{
    public readonly string $final;
    public string $path;

    public function __construct(string $path, string $lines)
    {
        $this->final = $path; $this->path = "$path.unconfirmed";
        if ($path === '' || str_contains($path, "\0")) {
            throw ToolError::usage("cannot write the vouchers' QR texts: --qr-file names no file: nothing was signed; name another place with --qr-file");
        }
        if (file_exists(Files::local($path)) || is_link(Files::local($path))) {
            throw ToolError::usage("cannot write the vouchers' QR texts: $path is there already (never overwritten): nothing was signed; name another place with --qr-file");
        }
        $made = false;
        $mask = umask(0177);   // a new file, readable and writable by its owner only, from its first moment
        try {
            $fh = @fopen(Files::local($this->path), 'x');   // exclusive: fails when the name is there
        } finally {
            umask($mask);
        }
        $ok = $fh !== false;
        if ($ok) {
            $made = true;
            $ok = @fwrite($fh, $lines) === strlen($lines) && @fflush($fh) && @fsync($fh);
            $ok = @fclose($fh) && $ok;
            $ok = $ok && $this->syncFolder();
        }
        if (!$ok) {
            if ($made) { @unlink(Files::local($this->path)); }
            throw ToolError::usage("cannot write the vouchers' QR texts to {$this->path} (a new file, owner-only): nothing was signed; name another place with --qr-file");
        }
    }

    /** The name too, not only the bytes, has to be on the disk. */
    private function syncFolder(): bool
    {
        if (DIRECTORY_SEPARATOR !== '/') { return true; }
        $folder = dirname(Files::local($this->final));
        $fh = @fopen($folder === '' ? '.' : $folder, 'r');
        if ($fh === false) { return false; }
        $ok = @fsync($fh);
        fclose($fh);
        return $ok;
    }

    /** Link and unlink, never rename: a rename would replace a file that is there. */
    private function name(string $to): bool
    {
        if (!@link(Files::local($this->path), Files::local($to)) || !@unlink(Files::local($this->path)) || !$this->syncFolder()) { return false; }
        $this->path = $to;
        return true;
    }

    /** What became of the file after the node's answer: its fields for the output. */
    public function settle(string $outcome): array
    {
        if ($outcome === 'accepted') {
            $state = $this->name($this->final) ? 'accepted' : 'accepted, not renamed';
        } elseif ($outcome === 'refused') {
            $this->name("{$this->final}.refused");
            $state = 'refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again';
        } else {
            $state = 'unconfirmed';
        }
        return ['qr_file' => $this->path, 'qr_file_state' => $state];
    }

    /** Only when nothing was signed: no creation can use these keys. */
    public function remove(): void { @unlink(Files::local($this->path)); }
}
