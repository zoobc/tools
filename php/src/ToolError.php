<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** An error that carries its exit code; $extra is merged into the JSON error object. */
class ToolError extends \Exception
{
    final public function __construct(int $code, string $message, public readonly array $extra = [])
    {
        parent::__construct($message, $code);
    }
    public static function usage(string $message): self { return new self(ExitCode::USAGE, $message); }
    /** The same error with other words, or with more fields. */
    public function with(?string $message = null, array $extra = []): static
    {
        return new static($this->getCode(), $message ?? $this->getMessage(), array_merge($this->extra, $extra));
    }
    public static function internal(string $message): self { return new self(ExitCode::INTERNAL, $message); }
    /** The JSON error object of the contract (section 4). */
    public function toArray(): array
    {
        // the fields of $extra after the four of every error; one of them that names the same key wins (Python's {**a, **b})
        return array_merge(['success' => false, 'error' => $this->getMessage(), 'exit_code' => $this->getCode(), 'error_class' => ExitCode::errorClass($this->getCode())], $this->extra);
    }
}
