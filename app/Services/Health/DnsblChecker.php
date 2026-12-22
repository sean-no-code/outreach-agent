<?php

namespace App\Services\Health;

use App\Models\Domain;
use App\Models\HealthCheck;

/**
 * Checks the domain against domain-based blocklists (Spamhaus DBL, SURBL,
 * URIBL). Best-effort: some lists refuse queries via large public resolvers,
 * so a clean result is "not known-listed", not a guarantee.
 */
class DnsblChecker
{
    public const LISTED = 'listed';

    public const CLEAR = 'clear';

    public const REFUSED = 'refused';

    public function __construct(
        protected DnsResolver $resolver,
    ) {}

    public function check(Domain $domain): void
    {
        $listedZones = [];
        $uncheckedZones = [];

        foreach (config('outreach.dnsbl_zones', []) as $zone) {
            $verdict = $this->interpret($this->resolver->aRecords("{$domain->name}.{$zone}"));

            if ($verdict === self::LISTED) {
                $listedZones[] = $zone;
            } elseif ($verdict === self::REFUSED) {
                $uncheckedZones[] = $zone;
            }
        }

        HealthCheck::query()->create([
            'checkable_type' => $domain->getMorphClass(),
            'checkable_id' => $domain->id,
            'check_type' => 'dnsbl',
            'status' => match (true) {
                $listedZones !== [] => HealthCheck::STATUS_FAIL,
                $uncheckedZones !== [] => HealthCheck::STATUS_WARN,
                default => HealthCheck::STATUS_OK,
            },
            'detail' => [
                'listed_zones' => $listedZones,
                'unchecked_zones' => $uncheckedZones,
                'zones_checked' => config('outreach.dnsbl_zones', []),
            ],
            'checked_at' => now(),
        ]);

        $domain->fill([
            'dnsbl_listed' => $listedZones !== [],
            'dnsbl_zones' => $listedZones ?: null,
            'dnsbl_unchecked_zones' => $uncheckedZones ?: null,
        ]);

        // Recomputed both ways, so a domain that comes off a list stops being
        // critical now rather than at the next day's DNS check.
        $domain->health_status = $domain->currentHealthStatus();
        $domain->save();
    }

    /**
     * What one blocklist's answer means.
     *
     * A listing is a 127.0.0.2+ answer (URIBL, SURBL bitmasks) or 127.0.1.x
     * (Spamhaus DBL). Two answers look like listings but are refusals:
     * 127.0.0.1, which URIBL and SURBL return for every name when the query
     * came through a shared resolver (AWS's included) or over the free quota,
     * and Spamhaus's 127.255.255.x error codes. Anything outside 127/8 is a
     * resolver rewriting the answer, so it tells us nothing either.
     *
     * @param  array<string>  $ips
     */
    public function interpret(array $ips): string
    {
        if ($ips === []) {
            return self::CLEAR;
        }

        foreach ($ips as $ip) {
            if (str_starts_with($ip, '127.') && $ip !== '127.0.0.1' && ! str_starts_with($ip, '127.255.')) {
                return self::LISTED;
            }
        }

        return self::REFUSED;
    }
}
