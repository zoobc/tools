<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** The options of one run of zbc-cli (spec/cli-contract.md 2). */
final class Options
{
    public string $api = 'http://localhost:8080';
    public bool $apiGiven = false, $feeGiven = false;
    /** Not given: the default fee, or 0 when a node's own account sends. */
    public ?int $fee = null;
    public int $timeout = 20;
    public string $genesis = '', $chain = '';
    public bool $jsonInput = false, $verbose = false, $encrypt = false, $hex = false, $offline = false, $help = false;
    public ?string $message = null, $token = null;
    /** approver, commission, timeout, instruction; null = no escrow. */
    public ?array $escrow = null;
    public ?int $timestamp = null;
    /** --rule <name>=on|off, as given: name => on. */
    public array $rules = [];
    /** A command's own options (--private, --allow ...): the description names them. */
    public array $opts = [];
}
