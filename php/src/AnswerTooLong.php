<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
declare(strict_types=1);

namespace Zoobc\Zbc;

/** The API's answer is longer than Client::ANSWER_LIMIT: it was not read to its end. */
final class AnswerTooLong extends ToolError
{
}
