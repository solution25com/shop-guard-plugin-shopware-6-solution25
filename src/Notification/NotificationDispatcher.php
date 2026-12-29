<?php declare(strict_types=1);

namespace Solu1Guard25\Notification;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Shopware\Core\Content\Mail\Service\AbstractMailSender;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;

final class NotificationDispatcher
{
    public const MAX_ATTEMPTS = 5;
    public const BACKOFF_MINUTES = [1, 5, 15, 60, 240];

    public function __construct(
        private readonly Connection $connection,
        private readonly AbstractMailSender $mailSender,
        private readonly SystemConfigService $config,
        private readonly LoggerInterface $logger,
        private readonly bool $disableDeliveryInStagingMode = true,
        private readonly ?CloudAlertDelivery $cloud = null,
    ) {
    }

    public function mailDeliveryDisabled(): bool
    {
        return (bool) $this->config->get('core.mailerSettings.disableDelivery')
            || ($this->disableDeliveryInStagingMode && $this->config->getBool('core.staging'));
    }

    /** @return array{sent: int, failed: int, retry: int, suppressed: int, cloud: int, fallback: int} */
    public function deliverDue(int $limit = 20, ?string $onlyType = null, ?int $onlyId = null): array
    {
        $result = ['sent' => 0, 'failed' => 0, 'retry' => 0, 'suppressed' => 0, 'cloud' => 0, 'fallback' => 0];
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $this->connection->executeStatement(
            "UPDATE s25_guard25_notification SET status = 'pending' WHERE status = 'sending' AND last_attempt_at < :stale",
            ['stale' => $now->modify('-10 minutes')->format('Y-m-d H:i:s.v')]
        );
        if ($this->cloud !== null) {
            $cloud = $this->cloud->deliverDue($limit, $onlyType, $onlyId);
            $result['cloud'] = $cloud['cloud'];
            $result['fallback'] = $cloud['fallback'];
            $result['retry'] += $cloud['retry'];
            $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        }
        $time = $now->format('Y-m-d H:i:s.v');
        $sql = "SELECT id FROM s25_guard25_notification WHERE status = 'pending' AND channel = :channel AND next_attempt_at <= :now";
        $params = ['channel' => NotificationService::CHANNEL_MAIL, 'now' => $time];
        if ($onlyType !== null) {
            $sql .= ' AND type = :type';
            $params['type'] = $onlyType;
        }
        if ($onlyId !== null) {
            $sql .= ' AND id = :id';
            $params['id'] = $onlyId;
        }
        $ids = $this->connection->fetchFirstColumn($sql . ' ORDER BY id LIMIT ' . max(1, min(500, $limit)), $params);
        $disabled = $this->mailDeliveryDisabled();
        foreach ($ids as $id) {
            $claimed = $this->connection->executeStatement(
                "UPDATE s25_guard25_notification SET status = 'sending', attempts = attempts + 1, last_attempt_at = :now WHERE id = :id AND status = 'pending'",
                ['id' => $id, 'now' => $time]
            );
            if ($claimed !== 1) {
                continue;
            }
            $row = $this->connection->fetchAssociative('SELECT * FROM s25_guard25_notification WHERE id = :id', ['id' => $id]);
            if ($row === false) {
                continue;
            }
            if ($disabled) {
                $this->finish((int) $id, 'suppressed', 'Mail delivery is disabled in Shopware (mailer setting or staging mode).');
                ++$result['suppressed'];
                continue;
            }
            try {
                $this->mailSender->send($this->buildEmail($row));
                $this->finish((int) $id, 'sent', null);
                ++$result['sent'];
            } catch (\Throwable $e) {
                $attempts = (int) $row['attempts'];
                $error = mb_substr($e::class . ': ' . $e->getMessage(), 0, 500);
                if ($attempts >= self::MAX_ATTEMPTS) {
                    $this->finish((int) $id, 'failed', $error);
                    ++$result['failed'];
                } else {
                    $this->connection->executeStatement(
                        "UPDATE s25_guard25_notification SET status = 'pending', next_attempt_at = :next, last_error = :error WHERE id = :id",
                        ['id' => $id, 'error' => $error, 'next' => $now->modify('+' . self::BACKOFF_MINUTES[$attempts - 1] . ' minutes')->format('Y-m-d H:i:s.v')]
                    );
                    ++$result['retry'];
                }
                $this->logger->warning('Security notification delivery failed', ['notification_id' => (int) $id, 'attempt' => $attempts, 'error' => $e::class]);
            }
        }

        return $result;
    }

    public function hasDue(): bool
    {
        return (bool) $this->connection->fetchOne(
            "SELECT 1 FROM s25_guard25_notification WHERE status = 'pending' AND next_attempt_at <= UTC_TIMESTAMP(3) LIMIT 1"
        );
    }

    private function finish(int $id, string $status, ?string $error): void
    {
        $this->connection->executeStatement(
            'UPDATE s25_guard25_notification SET status = :status, last_error = :error WHERE id = :id',
            ['id' => $id, 'status' => $status, 'error' => $error]
        );
    }

    /** @param array<string, mixed> $row */
    private function buildEmail(array $row): Email
    {
        $sender = $this->config->getString('core.mailerSettings.senderAddress')
            ?: $this->config->getString('core.basicInformation.email');
        if (filter_var($sender, FILTER_VALIDATE_EMAIL) === false) {
            throw new \RuntimeException('No valid sender address configured (core.basicInformation.email).');
        }
        $name = $this->config->getString('core.basicInformation.shopName') ?: 'Shopware';

        return (new Email())
            ->from(new Address($sender, $name . ' Security'))
            ->to((string) $row['recipient'])
            ->subject((string) $row['subject'])
            ->text((string) $row['body_text'])
            ->html((string) $row['body_html']);
    }
}
