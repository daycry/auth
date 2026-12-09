<?php

declare(strict_types=1);

/**
 * This file is part of Daycry Auth.
 *
 * (c) Daycry <daycry9@proton.me>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Daycry\Auth\Exceptions;

use CodeIgniter\Exceptions\RuntimeException;
use Config\Services;

class ValidationException extends RuntimeException
{
    /**
     * @var array<string, string>
     */
    private array $fieldErrors = [];

    /**
     * @param array<string, string> $errors
     */
    public static function forFields(array $errors): self
    {
        $message = 'Validation error:';

        foreach ($errors as $field => $error) {
            $message .= ' [' . $field . '] ' . $error;
        }

        $exception              = new self($message);
        $exception->fieldErrors = $errors;

        return $exception;
    }

    /**
     * @return array<string, string>
     */
    public function errors(): array
    {
        return $this->fieldErrors;
    }

    public static function validationtMethodParamsError($param)
    {
        $parser = Services::parser();

        return new self($parser->setData(['param' => $param])->renderString(lang('Auth.invalidParamsForMethod')));
    }

    public static function validationData()
    {
        return new self('');
    }
}
