<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\MorphMany;

class Domain extends Model
{
    use HasFactory;

    public const HEALTH_HEALTHY = 'healthy';

    public const HEALTH_WARNING = 'warning';

    public const HEALTH_CRITICAL = 'critical';

    public const HEALTH_UNKNOWN = 'unknown';

    protected $fillable = [
        'name', 'dkim_selector', 'spf_status', 'dkim_status', 'dmarc_status',
        'dnsbl_listed', 'dnsbl_zones', 'dnsbl_unchecked_zones', 'health_status', 'last_dns_checked_at',
    ];

    protected function casts(): array
    {
        return [
            'dnsbl_listed' => 'boolean',
            'dnsbl_zones' => 'array',
            'dnsbl_unchecked_zones' => 'array',
            'last_dns_checked_at' => 'datetime',
        ];
    }

    public function mailboxes(): HasMany
    {
        return $this->hasMany(Mailbox::class);
    }

    public function healthChecks(): MorphMany
    {
        return $this->morphMany(HealthCheck::class, 'checkable');
    }

    /**
     * The domain's overall verdict, from what the last checks stored.
     *
     * Shared by the DNS and blocklist checks so either one can lift or set it
     * without waiting for the other. A blocklist that refused to answer is
     * not counted: that says nothing about the domain.
     */
    public function currentHealthStatus(): string
    {
        if ($this->dnsbl_listed) {
            return self::HEALTH_CRITICAL;
        }

        // The DNS records have not been checked yet, so there is no verdict.
        if (in_array($this->spf_status, [null, 'unknown'], true) && in_array($this->dkim_status, [null, 'unknown'], true)) {
            return self::HEALTH_UNKNOWN;
        }

        if ($this->spf_status === 'missing' || $this->dkim_status === 'missing') {
            return self::HEALTH_CRITICAL;
        }

        if ($this->spf_status === 'warn' || $this->dmarc_status !== 'ok') {
            return self::HEALTH_WARNING;
        }

        return self::HEALTH_HEALTHY;
    }

    public function dkimSelector(): string
    {
        return $this->dkim_selector ?: config('outreach.dkim_default_selector');
    }
}
