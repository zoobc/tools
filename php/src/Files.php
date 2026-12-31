<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/**
 * A file named by an argument is a file of this machine. PHP's file functions open a URL when a name looks like one
 * (http://, https://, ftp://, php://, data:, phar://, compress.zlib://): a typed name would make the tool ask a host, also
 * with --offline, and sign what it answers. Every name an argument, an option or --json-input gives passes through local()
 * before a file function sees it.
 */
final class Files
{
    /**
     * The same name as a path no stream wrapper takes: an absolute path as it is, any other with ./ before it. A name like
     * http://host/x is then a path under a folder called "http:", which is not there.
     */
    public static function local(string $path): string
    {
        if ($path === '' || $path[0] === '/') { return $path; }
        if (DIRECTORY_SEPARATOR === '\\' && ($path[0] === '\\' || preg_match('~\A[A-Za-z]:[\\\\/]~', $path) === 1)) { return $path; }
        return "./$path";
    }

    /** The bytes of the file of that name; null when there is none that can be read (no name, a folder, a name with a zero byte). */
    public static function read(string $path): ?string
    {
        if ($path === '' || str_contains($path, "\0")) { return null; }
        $local = self::local($path);
        if (@is_dir($local)) { return null; }
        $content = @file_get_contents($local);
        return $content === false ? null : $content;
    }
}
