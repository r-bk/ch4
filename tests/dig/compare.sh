#!/usr/bin/env bash
#
# Compares the output of ch4 with that of dig, for every record of the zones
# in this directory. Simulates a server that sends every record type that
# ch4 reads: BIND serves the zones from a container, and dig runs in the same
# container, so that its version matches the server's.
#
# Usage: tests/dig/compare.sh <path to ch4>

set -euo pipefail

image=internetsystemsconsortium/bind9:9.20@sha256:1b79cac9c1f83c459a0171dd62130f2b195807afa192e9b4287cb67f07b84aed
container=ch4-dig-$$
dir=$(cd "$(dirname "$0")" && pwd)
ch4=$1

# the types that ch4 prints as dig does; ch4 prints the data of every other
# type in the generic form of RFC 3597, and +short fails on it
printed=" A NS CNAME SOA PTR HINFO MX TXT AAAA SRV SPF CAA DS SSHFP TLSA NAPTR
 SVCB HTTPS DNSKEY CDNSKEY RRSIG NSEC NSEC3 NSEC3PARAM CDS RP AFSDB KX PX
 DNAME LOC GPOS RESINFO CERT KEY IPSECKEY DHCID OPENPGPKEY SMIMEA HIP URI NSAP
 APL CSYNC ZONEMD DSYNC NID L32 L64 LP EUI48 EUI64 MD MF MB MG MR MINFO NULL
 WKS X25 ISDN NINFO AVC WALLET RT NSAP-PTR TALINK SIG NXT DLV TA RKEY A6
 AMTRELAY EID NIMLOC ATMA HHIT BRID SINK DOA "

is_printed() {
    [[ $printed == *[[:space:]]$1[[:space:]]* ]]
}

# the types whose data ch4 prints in class IN alone, but A, which it prints
# in class HS too; in another class ch4 prints their data in the generic
# form, as dig does but for A of class CH, which no zone holds, and +short
# of ch4 fails on them
class_in_only=" A A6 AAAA APL ATMA DHCID EID HTTPS KX NIMLOC NSAP NSAP-PTR PX SRV
 SVCB WKS "

# Tells whether ch4 prints the data of a type in a class in the generic form.
is_generic_in() {
    local class=$1 rtype=$2
    [[ $class != IN && $class_in_only == *[[:space:]]$rtype[[:space:]]* ]] &&
        ! [[ $class == HS && $rtype == A ]]
}

run_dig() {
    docker exec "$container" dig @127.0.0.1 +norec "$@"
}

# Runs ch4, and reports a failure of it, with what it printed, on one line.
run_ch4() {
    local output status=0
    output=$("$ch4" @"$address" +norec "$@" 2>&1) || status=$?
    if [[ $status -eq 0 ]]; then
        printf '%s\n' "$output"
    else
        printf 'ch4 failed: %s\n' "${output//$'\n'/ }"
    fi
}

# Keeps the record lines of ch4 output, as dig prints them with +noall
# +answer +authority +additional.
records() {
    grep -v -e '^;' -e '^$' || true
}

# Reduces a record line to its owner, TTL, class and type, separated by one
# space, followed by the record data as it is. dig aligns the columns with
# tabs, ch4 with spaces.
columns() {
    awk '{
        data = $0
        for (i = 1; i <= 4; i++) sub(/^[^ \t]+[ \t]*/, "", data)
        print $1, $2, $3, $4, data
    }' | sort
}

# Keeps a record of a type that ch4 prints as dig does, the owner, TTL,
# class and type of a record of any other type, and a failure of ch4.
comparable() {
    local line owner ttl class rtype
    while IFS= read -r line; do
        [[ -n $line ]] || continue
        read -r owner ttl class rtype _ <<<"$line"
        if is_printed "$rtype" || [[ $line == "ch4 failed"* ]]; then
            printf '%s\n' "$line"
        else
            printf '%s %s %s %s\n' "$owner" "$ttl" "$class" "$rtype"
        fi
    done
}

# Lists the owner, class and type of every record of the zones, in
# lowercase.
zone_records() {
    grep -h -v -e '^[;$]' -e '^$' "$dir"/*.zone |
        awk '{ print tolower($1), tolower($3), tolower($4) }' | sort -u
}

failures=0
queries=0

# Reports a failure.
fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}

# Compares the two outputs of one query and reports a difference.
check() {
    local what=$1 expected=$2 actual=$3
    if [[ $expected != "$actual" ]]; then
        fail "$what"
        diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") |
            sed 's/^/    /' || true
    fi
}

# Serve a copy of the zones, since BIND drops a secondary zone whose file is
# older than the expire time of the zone. Start BIND on a network of its own,
# so that two runs on one machine do not share a port, and remove it on exit.
zones=$(mktemp -d)
cp "$dir"/named.conf "$dir"/*.zone "$zones"
chmod -R a+rX "$zones"
trap 'docker rm -f -v "$container" >/dev/null 2>&1 || true; rm -rf "$zones"' EXIT
docker run -d --name "$container" --cpus=1 --memory=256m \
    -v "$zones:/etc/bind:ro" "$image" -g -c /etc/bind/named.conf >/dev/null
address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$container")

# wait until every zone is loaded, in its class
mapfile -t zone_classes < <(
    grep -h -v -e '^[;$]' -e '^$' "$dir"/*.zone | awk '$4 == "SOA" { print $1, $3 }'
)
for zone_class in "${zone_classes[@]}"; do
    read -r zone class <<<"$zone_class"
    for _ in $(seq 50); do
        if [[ $(run_dig +noall +answer "$zone" SOA "$class" 2>/dev/null) == *SOA* ]]; then
            continue 2
        fi
        sleep 0.2
    done
    echo "BIND did not load the zone $zone of class $class"
    docker logs "$container"
    exit 1
done

# Query every owner, class and type of the zones. BIND answers no query for
# RRSIG and NSEC3 records: it sends an RRSIG record with the records it
# signs, and an NSEC3 record in the denial of a name.
mapfile -t questions < <(
    grep -h -v -e '^[;$]' -e '^$' "$dir"/*.zone |
        awk '$4 != "RRSIG" && $4 != "NSEC3" { print $1, $3, $4 }' |
        sort -u
)

# the denial of a name that does not exist, with its NSEC3 records
questions+=("nx.nsec3.example. IN A")

seen=""
for question in "${questions[@]}"; do
    read -r owner class rtype <<<"$question"
    queries=$((queries + 1))

    # print the response and compare its records
    expected=$(run_dig +dnssec +noall +answer +authority +additional \
        "$owner" "$rtype" "$class" | columns)
    seen+="$expected"$'\n'
    expected=$(printf '%s\n' "$expected" | comparable)
    actual=$(run_ch4 +dnssec "$owner" "$rtype" "$class" | records |
        columns | comparable)
    check "$owner $class $rtype" "$expected" "$actual"

    # print the record data alone with +short, for a printed type that the
    # zones hold; +short fails on a LOC record of a version other than 0 and
    # an ATMA record of a format other than 0 and 1, which rsdns refuses, and
    # on a record that dig prints in the generic form in its class, while dig
    # prints them in the generic form
    if is_printed "$rtype" && ! is_generic_in "$class" "$rtype" &&
        [[ $owner != nx.* && $owner != loc-v1.* ]] &&
        [[ $owner != atma-format2.* ]]; then
        expected=$(run_dig +short "$owner" "$rtype" "$class" | sort)
        actual=$(run_ch4 +short "$owner" "$rtype" "$class" | sort)
        check "$owner $class $rtype +short" "$expected" "$actual"
    fi
done

# check that every record of the zones was in a response
missing=$(comm -23 <(zone_records) <(
    printf '%s' "$seen" |
        awk 'NF { print tolower($1), tolower($3), tolower($4) }' | sort -u
))
if [[ -n $missing ]]; then
    fail "records in no response:"
    printf '%s\n' "$missing" | sed 's/^/    /'
fi

# Keeps the EDNS options of the OPT pseudosection, with the names that dig
# gives them replaced by the names of IANA that ch4 prints and the random
# cookies left out, and a failure of ch4.
options() {
    awk '/^;; OPT PSEUDOSECTION:/ { opt = 1; next }
        opt && !/^; / { opt = 0 }
        (opt && !/^; EDNS:/) || /^ch4 failed/' |
        sed -e 's/^; EDE:/; Extended DNS Error:/' \
            -e 's/^; CLIENT-SUBNET:/; edns-client-subnet:/' \
            -e 's/^; EXPIRE:/; EDNS EXPIRE:/' \
            -e 's/^; TCP-KEEPALIVE:/; edns-tcp-keepalive:/' \
            -e 's/^; COOKIE: [0-9a-f]*/; COOKIE: <cookie>/'
}

# the queries whose responses carry EDNS options:
# - the refusal of a name in a zone that BIND does not serve, with recursion
#   desired, carries an Extended DNS Error
# - the answer to +nsid carries the server-id of named.conf
# - the answer to +subnet echoes the subnet with a scope of 0
# - the answer to +expire for a secondary zone carries its expire timer
# - the answer to +keepalive over TCP carries the timeout of BIND
# - the answer to +cookie carries the client cookie and a server cookie
# - +ednsopt asks for an NSID, and sends a subnet, which the answer echoes
option_queries=(
    "nothere.test A +rec"
    "example SOA +nsid"
    "example SOA +subnet=192.0.2.1/24"
    "example SOA +subnet=2001:db8::1/56"
    "example SOA +subnet=10/8"
    "example SOA +subnet=0"
    "obsolete.example SOA +expire"
    "example SOA +tcp +keepalive"
    "example SOA +cookie"
    "example SOA +ednsopt=3"
    "example SOA +ednsopt=8:00011800c00002"
)

# print the responses and compare their options; the expire timer counts
# down, so a second may pass between the two responses: print them again
for query in "${option_queries[@]}"; do
    read -ra words <<<"$query"
    queries=$((queries + 1))
    for _ in 1 2 3; do
        expected=$(run_dig +nocookie "${words[@]}" | options)
        actual=$(run_ch4 +nocookie "${words[@]}" | options)
        [[ $expected != "$actual" ]] || break
    done
    if [[ -z $expected ]]; then
        fail "$query: no option from dig"
    fi
    check "$query options" "$expected" "$actual"
done

echo "$queries queries, $failures failures"
if [[ $failures -ne 0 ]]; then
    docker logs "$container" 2>&1 | grep -i -e error -e warning || true
    exit 1
fi
