<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('domains', function (Blueprint $table) {
            // Blocklists that refused to answer on the last check. Kept apart
            // from dnsbl_zones because "could not ask" is not "listed".
            $table->json('dnsbl_unchecked_zones')->nullable()->after('dnsbl_zones');
        });
    }

    public function down(): void
    {
        Schema::table('domains', function (Blueprint $table) {
            $table->dropColumn('dnsbl_unchecked_zones');
        });
    }
};
