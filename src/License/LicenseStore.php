<?php declare(strict_types=1);

namespace Solu1Guard25\License;

use Doctrine\DBAL\Connection;

final class LicenseStore
{
    private const TABLE = 's25_guard25_license';

    public function __construct(private readonly Connection $connection)
    {
    }

    /** @return array<string, mixed>|null */
    public function load(): ?array
    {
        $row = $this->connection->fetchAssociative('SELECT * FROM `' . self::TABLE . '` WHERE `id` = 1');

        return $row === false ? null : $row;
    }

    /** @param array<string, mixed> $values */
    public function save(array $values): void
    {
        $values['updated_at'] = self::now();
        if ($this->load() === null) {
            $this->connection->insert(self::TABLE, ['id' => 1] + $values);

            return;
        }
        $this->connection->update(self::TABLE, $values, ['id' => 1]);
    }

    /** @param array<string, mixed> $values */
    public function update(array $values, string $storedKey): bool
    {
        $values['updated_at'] = self::now();

        return (int) $this->connection->update(self::TABLE, $values, ['id' => 1, 'license_key' => $storedKey]) > 0;
    }

    public function clear(): void
    {
        $this->connection->executeStatement('DELETE FROM `' . self::TABLE . '` WHERE `id` = 1');
    }

    public static function now(): string
    {
        return gmdate('Y-m-d H:i:s.000');
    }
}
