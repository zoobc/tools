<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** Escrow terms of a transfer (the --escrow-* options); $timeout is an absolute Unix time in seconds. */
final class Escrow
{
    /**
     * $approverBytes: the approver as typed bytes, instead of $approver. $escrowRequestId: the EscrowRequest this escrow funds
     * (spec/signing.md 3); 0 = none.
     */
    public function __construct(public readonly string $approver, public readonly int $commission = 0, public readonly int $timeout = 0, public readonly string $instruction = '',
                                public readonly string $approverBytes = '', public readonly int $escrowRequestId = 0) {}

    /** The approver's typed account. NodeAccountError when the text names a node. */
    public function approverAccount(): string
    {
        return $this->approverBytes !== '' ? $this->approverBytes : Address::parseAccount($this->approver, '', 'approver')->bytes();
    }

    /** The escrow block of the envelope (spec/signing.md section 3). */
    public function bytes(): string
    {
        $request = $this->escrowRequestId !== 0 ? "\x01" . Encoding::le32(0) . Encoding::le64($this->escrowRequestId) : "\0";
        return $this->approverAccount() . Encoding::le64($this->commission) . Encoding::le64($this->timeout)
            . Encoding::le32(strlen($this->instruction)) . $this->instruction . $request;
    }

    /** The escrow object of the submit payload. */
    public function payload(): array
    {
        $m = ['approver_address' => bin2hex($this->approverAccount()), 'commission' => $this->commission, 'timeout' => $this->timeout];
        if ($this->instruction !== '') { $m['instruction'] = $this->instruction; }
        if ($this->escrowRequestId !== 0) { $m['multi_party'] = true; $m['escrow_request_id'] = (string) $this->escrowRequestId; }
        return $m;
    }
}
