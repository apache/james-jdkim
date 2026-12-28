/****************************************************************
 * Licensed to the Apache Software Foundation (ASF) under one   *
 * or more contributor license agreements.  See the NOTICE file *
 * distributed with this work for additional information        *
 * regarding copyright ownership.  The ASF licenses this file   *
 * to you under the Apache License, Version 2.0 (the            *
 * "License"); you may not use this file except in compliance   *
 * with the License.  You may obtain a copy of the License at   *
 *                                                              *
 *   http://www.apache.org/licenses/LICENSE-2.0                 *
 *                                                              *
 * Unless required by applicable law or agreed to in writing,   *
 * software distributed under the License is distributed on an  *
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY       *
 * KIND, either express or implied.  See the License for the    *
 * specific language governing permissions and limitations      *
 * under the License.                                           *
 ****************************************************************/

package org.apache.james.jdkim.api;

import org.apache.james.jdkim.impl.DNSPublicKeyRecordRetriever;
import org.apache.james.jdkim.impl.MultiplexingPublicKeyRecordRetriever;
import org.xbill.DNS.Lookup;
import org.xbill.DNS.Resolver;

import java.time.Duration;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

public class VerifierOptions {
    /**
     * System property holding the default of {@link Builder#withMaxSignatures(int)}.
     */
    public static final String MAX_SIGNATURE_COUNT_PROPERTY = "james.dkim.max-signature.count";
    private static final int DEFAULT_MAX_SIGNATURE_COUNT = 32;
    /**
     * System property holding the default of {@link Builder#withKeyLookupBudget(Duration)}, in seconds.
     */
    public static final String KEY_LOOKUP_BUDGET_SECONDS_PROPERTY = "james.dkim.key-lookup-budget.seconds";
    private static final long DEFAULT_KEY_LOOKUP_BUDGET_SECONDS = 30;
    /**
     * System property holding the default of {@link Builder#withMinimumRsaKeyBits(int)}.
     */
    public static final String MIN_RSA_KEY_BITS_PROPERTY = "james.dkim.min-rsa-key-bits";
    private static final int DEFAULT_MIN_RSA_KEY_BITS = 1024;
    /**
     * System property holding the default of {@link Builder#withMaximumRsaKeyBits(int)}.
     */
    public static final String MAX_RSA_KEY_BITS_PROPERTY = "james.dkim.max-rsa-key-bits";
    private static final int DEFAULT_MAX_RSA_KEY_BITS = 8192;
    /**
     * System property holding the default of {@link Builder#withRsaSha1Allowed(boolean)}.
     */
    public static final String RSA_SHA1_ALLOWED_PROPERTY = "james.dkim.rsa-sha1.allowed";
    /**
     * System property holding the default of {@link Builder#withUnsignedDuplicateFieldPolicy(UnsignedDuplicateFieldPolicy)}.
     */
    public static final String UNSIGNED_DUPLICATE_FIELD_POLICY_PROPERTY = "james.dkim.unsigned-duplicate-field.policy";
    private static final UnsignedDuplicateFieldPolicy DEFAULT_UNSIGNED_DUPLICATE_FIELD_POLICY = UnsignedDuplicateFieldPolicy.REJECT;
    /**
     * System property holding the default of {@link Builder#withBodyLengthPolicy(BodyLengthPolicy)}.
     */
    public static final String BODY_LENGTH_POLICY_PROPERTY = "james.dkim.body-length.policy";
    private static final BodyLengthPolicy DEFAULT_BODY_LENGTH_POLICY = BodyLengthPolicy.FLAG;
    /**
     * The fields RFC 5322 section 3.6 allows once, for {@link Builder#withSingleInstanceFields(Collection)}.
     * Real-world mail often duplicates some of them (To, Cc, References...) and a signature leaving the
     * extra instance unsigned is still valid under RFC 6376: rejecting it refuses legitimate mail.
     */
    public static final Set<String> RFC_5322_SINGLE_INSTANCE_FIELDS = Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
            "from", "sender", "reply-to", "to", "cc", "bcc", "subject", "date", "message-id", "in-reply-to", "references")));
    /**
     * Default of {@link Builder#withSingleInstanceFields(Collection)}: From, the field RFC 6376 section 8.15
     * is about and the one DMARC relies on.
     */
    public static final Set<String> DEFAULT_SINGLE_INSTANCE_FIELDS = Collections.singleton("from");

    private final Duration clockDriftTolerance;
    private final int maxSignatures;
    private final Duration keyLookupBudget;
    private final int minimumRsaKeyBits;
    private final int maximumRsaKeyBits;
    private final boolean rsaSha1Allowed;
    private final UnsignedDuplicateFieldPolicy unsignedDuplicateFieldPolicy;
    private final Set<String> singleInstanceFields;
    private final BodyLengthPolicy bodyLengthPolicy;
    private final PublicKeyRecordRetriever publicKeyRecordRetriever;
    private final Resolver dnsResolver;

    public static class Builder {
        private Duration clockDriftTolerance = Duration.ofSeconds(300);
        private int maxSignatures = Integer.getInteger(MAX_SIGNATURE_COUNT_PROPERTY, DEFAULT_MAX_SIGNATURE_COUNT);
        private Duration keyLookupBudget = Duration.ofSeconds(
                Long.getLong(KEY_LOOKUP_BUDGET_SECONDS_PROPERTY, DEFAULT_KEY_LOOKUP_BUDGET_SECONDS));
        private int minimumRsaKeyBits = Integer.getInteger(MIN_RSA_KEY_BITS_PROPERTY, DEFAULT_MIN_RSA_KEY_BITS);
        private int maximumRsaKeyBits = Integer.getInteger(MAX_RSA_KEY_BITS_PROPERTY, DEFAULT_MAX_RSA_KEY_BITS);
        private boolean rsaSha1Allowed = "true".equalsIgnoreCase(System.getProperty(RSA_SHA1_ALLOWED_PROPERTY, "false").trim());
        private UnsignedDuplicateFieldPolicy unsignedDuplicateFieldPolicy = defaultUnsignedDuplicateFieldPolicy();
        private Set<String> singleInstanceFields = DEFAULT_SINGLE_INSTANCE_FIELDS;
        private BodyLengthPolicy bodyLengthPolicy = defaultBodyLengthPolicy();
        private Resolver dnsResolver = Lookup.getDefaultResolver();
        private PublicKeyRecordRetriever publicKeyRecordRetriever;
        private boolean publicKeyRecordRetrieverSet = false;

        /**
         * Sets the clock drift tolerance for signature verification, default is 300 seconds.
         *
         * @param clockDriftTolerance a {@link Duration}
         * @return {@link Builder}
         */
        public Builder withClockDriftTolerance(Duration clockDriftTolerance) {
            this.clockDriftTolerance = clockDriftTolerance;
            return this;
        }

        /**
         * Sets a custom PublicKeyRecordRetriever. If not set, a DNS retriever using the resolver of
         * {@link #withDnsResolver(Resolver)} is used.
         *
         * @param publicKeyRecordRetriever a {@link PublicKeyRecordRetriever}
         * @return {@link Builder}
         */
        public Builder withPublicKeyRecordRetriever(PublicKeyRecordRetriever publicKeyRecordRetriever) {
            this.publicKeyRecordRetriever = publicKeyRecordRetriever;
            this.publicKeyRecordRetrieverSet = true;
            return this;
        }

        /**
         * Sets the maximum number of DKIM-Signature fields verified per message, as allowed by RFC 6376 section 6.1.
         * The fields beyond it are reported as PERMERROR, without key lookup. Defaults to the
         * {@value #MAX_SIGNATURE_COUNT_PROPERTY} system property, or 32.
         *
         * @param maxSignatures a strictly positive number of signatures
         * @return {@link Builder}
         */
        public Builder withMaxSignatures(int maxSignatures) {
            this.maxSignatures = maxSignatures;
            return this;
        }

        /**
         * Sets the time the key lookups of one message may take in total. Once it is spent, the signatures whose
         * key was not looked up yet get a TEMPERROR result. The lookup in progress is not interrupted: its own
         * limit is the timeout of the resolver. Defaults to the
         * {@value #KEY_LOOKUP_BUDGET_SECONDS_PROPERTY} system property, or 30 seconds.
         *
         * @param keyLookupBudget a strictly positive {@link Duration}
         * @return {@link Builder}
         */
        public Builder withKeyLookupBudget(Duration keyLookupBudget) {
            this.keyLookupBudget = keyLookupBudget;
            return this;
        }

        /**
         * Sets the minimum length, in bits, of the RSA keys whose signatures are accepted. Shorter keys get a
         * PERMERROR result. RFC 8301 section 3.2: signers MUST use keys of at least 1024 bits, and verifiers
         * MAY take the key length into account. Defaults to the {@value #MIN_RSA_KEY_BITS_PROPERTY} system
         * property, or 1024.
         *
         * @param minimumRsaKeyBits a positive number of bits, 0 to accept any key
         * @return {@link Builder}
         */
        public Builder withMinimumRsaKeyBits(int minimumRsaKeyBits) {
            this.minimumRsaKeyBits = minimumRsaKeyBits;
            return this;
        }

        /**
         * Sets the maximum length, in bits, of the RSA keys whose signatures are accepted. Longer keys get a
         * PERMERROR result, without verifying the signature. RFC 8301 section 3.2 requires verifiers to handle
         * keys of 1024 to 4096 bits. Defaults to the {@value #MAX_RSA_KEY_BITS_PROPERTY} system property, or 8192.
         *
         * @param maximumRsaKeyBits a number of bits, at least the minimum
         * @return {@link Builder}
         */
        public Builder withMaximumRsaKeyBits(int maximumRsaKeyBits) {
            this.maximumRsaKeyBits = maximumRsaKeyBits;
            return this;
        }

        /**
         * Sets whether a=rsa-sha1 signatures are accepted. RFC 8301 section 3.1: "rsa-sha1 MUST NOT be used
         * for signing or verifying", yet much legitimate mail is still signed with it. When refused, such
         * signatures get a PERMERROR result, without key lookup. Defaults to the
         * {@value #RSA_SHA1_ALLOWED_PROPERTY} system property, or false.
         *
         * @param rsaSha1Allowed false to follow RFC 8301
         * @return {@link Builder}
         */
        public Builder withRsaSha1Allowed(boolean rsaSha1Allowed) {
            this.rsaSha1Allowed = rsaSha1Allowed;
            return this;
        }

        /**
         * Sets what happens to a signature when the message holds more instances of a single-instance field
         * (see {@link #withSingleInstanceFields(Collection)}) listed in its h= tag than h= lists, and more than one
         * in total:
         * the extra instance is not signed, yet mail clients usually display the top-most one.
         * See RFC 6376 section 8.15. Signers protect themselves by listing the field once more in h=
         * than it appears ("h=from:from"). Defaults to the
         * {@value #UNSIGNED_DUPLICATE_FIELD_POLICY_PROPERTY} system property, or {@link UnsignedDuplicateFieldPolicy#REJECT}.
         *
         * @param unsignedDuplicateFieldPolicy an {@link UnsignedDuplicateFieldPolicy}
         * @return {@link Builder}
         */
        public Builder withUnsignedDuplicateFieldPolicy(UnsignedDuplicateFieldPolicy unsignedDuplicateFieldPolicy) {
            this.unsignedDuplicateFieldPolicy = unsignedDuplicateFieldPolicy;
            return this;
        }

        /**
         * Sets the names of the fields expected once per message, checked by
         * {@link #withUnsignedDuplicateFieldPolicy(UnsignedDuplicateFieldPolicy)}. Case-insensitive.
         * Defaults to From only ({@link #DEFAULT_SINGLE_INSTANCE_FIELDS}): {@link #RFC_5322_SINGLE_INSTANCE_FIELDS}
         * checks every field RFC 5322 allows once, at the cost of failing legitimate mail duplicating one of them.
         *
         * @param singleInstanceFields field names
         * @return {@link Builder}
         */
        public Builder withSingleInstanceFields(Collection<String> singleInstanceFields) {
            if (singleInstanceFields == null) {
                this.singleInstanceFields = null;
                return this;
            }
            Set<String> names = new LinkedHashSet<>();
            for (String name : singleInstanceFields) {
                if (name == null || name.trim().isEmpty()) {
                    throw new IllegalArgumentException("singleInstanceFields can not hold a blank name");
                }
                names.add(Headers.lowerCaseFieldName(name.trim()));
            }
            this.singleInstanceFields = Collections.unmodifiableSet(names);
            return this;
        }

        /**
         * Sets what happens to a signature whose l= tag leaves body octets unsigned: anyone holding such a
         * signature can append content of their choice after the signed length. See RFC 6376 section 8.2.
         * The octets are counted after body canonicalization. Defaults to the
         * {@value #BODY_LENGTH_POLICY_PROPERTY} system property, or {@link BodyLengthPolicy#FLAG}.
         *
         * @param bodyLengthPolicy a {@link BodyLengthPolicy}
         * @return {@link Builder}
         */
        public Builder withBodyLengthPolicy(BodyLengthPolicy bodyLengthPolicy) {
            this.bodyLengthPolicy = bodyLengthPolicy;
            return this;
        }

        /**
         * A custom dns resolver, used to retrieve the public keys unless
         * {@link #withPublicKeyRecordRetriever(PublicKeyRecordRetriever)} sets a retriever.
         * These lookups use a cache of their own, not the JVM-wide default cache of dnsjava.
         *
         * @param dnsResolver a {@link Resolver}
         * @return {@link Builder}
         */
        public Builder withDnsResolver(Resolver dnsResolver) {
            this.dnsResolver = dnsResolver;
            return this;
        }

        public VerifierOptions build() {
            return new VerifierOptions(this);
        }
    }

    private VerifierOptions(Builder builder) {
        if (builder.clockDriftTolerance == null) {
            throw new IllegalArgumentException("clockDriftTolerance can not be null");
        }
        if (builder.clockDriftTolerance.isNegative()) {
            throw new IllegalArgumentException("clockDriftTolerance must not be negative");
        }

        if (builder.maxSignatures <= 0) {
            throw new IllegalArgumentException("maxSignatures must be strictly positive");
        }

        if (builder.keyLookupBudget == null) {
            throw new IllegalArgumentException("keyLookupBudget can not be null");
        }

        if (builder.keyLookupBudget.isNegative() || builder.keyLookupBudget.isZero()) {
            throw new IllegalArgumentException("keyLookupBudget must be strictly positive");
        }

        if (builder.minimumRsaKeyBits < 0) {
            throw new IllegalArgumentException("minimumRsaKeyBits must not be negative");
        }

        if (builder.maximumRsaKeyBits < builder.minimumRsaKeyBits) {
            throw new IllegalArgumentException("maximumRsaKeyBits must not be lower than minimumRsaKeyBits");
        }

        if (builder.unsignedDuplicateFieldPolicy == null) {
            throw new IllegalArgumentException("unsignedDuplicateFieldPolicy can not be null");
        }

        if (builder.singleInstanceFields == null) {
            throw new IllegalArgumentException("singleInstanceFields can not be null");
        }

        if (builder.bodyLengthPolicy == null) {
            throw new IllegalArgumentException("bodyLengthPolicy can not be null");
        }

        if (builder.publicKeyRecordRetrieverSet && builder.publicKeyRecordRetriever == null) {
            throw new IllegalArgumentException("publicKeyRecordRetriever can not be null");
        }

        if (builder.dnsResolver == null) {
            throw new IllegalArgumentException("dnsResolver can not be null");
        }

        this.clockDriftTolerance = builder.clockDriftTolerance;
        this.maxSignatures = builder.maxSignatures;
        this.keyLookupBudget = builder.keyLookupBudget;
        this.minimumRsaKeyBits = builder.minimumRsaKeyBits;
        this.maximumRsaKeyBits = builder.maximumRsaKeyBits;
        this.rsaSha1Allowed = builder.rsaSha1Allowed;
        this.unsignedDuplicateFieldPolicy = builder.unsignedDuplicateFieldPolicy;
        this.singleInstanceFields = builder.singleInstanceFields;
        this.bodyLengthPolicy = builder.bodyLengthPolicy;
        this.dnsResolver = builder.dnsResolver;
        this.publicKeyRecordRetriever = builder.publicKeyRecordRetrieverSet
                ? builder.publicKeyRecordRetriever
                : new MultiplexingPublicKeyRecordRetriever("dns", new DNSPublicKeyRecordRetriever(builder.dnsResolver));
    }

    /**
     * Gets current clock drift tolerance used for signature verification
     *
     * @return {@link Duration}
     */
    public Duration getClockDriftTolerance() {
        return clockDriftTolerance;
    }

    /**
     * Gets the maximum number of DKIM-Signature fields verified per message
     *
     * @return the maximum number of signatures
     */
    public int getMaxSignatures() {
        return maxSignatures;
    }

    /**
     * Gets the time the key lookups of one message may take in total
     *
     * @return {@link Duration}
     */
    public Duration getKeyLookupBudget() {
        return keyLookupBudget;
    }

    /**
     * Gets the minimum length, in bits, of the RSA keys whose signatures are accepted
     *
     * @return a number of bits
     */
    public int getMinimumRsaKeyBits() {
        return minimumRsaKeyBits;
    }

    /**
     * Gets the maximum length, in bits, of the RSA keys whose signatures are accepted
     *
     * @return a number of bits
     */
    public int getMaximumRsaKeyBits() {
        return maximumRsaKeyBits;
    }

    /**
     * Gets whether a=rsa-sha1 signatures are accepted
     *
     * @return true if they are
     */
    public boolean isRsaSha1Allowed() {
        return rsaSha1Allowed;
    }

    /**
     * Gets what happens to a signature leaving an instance of a single-instance field unsigned
     *
     * @return {@link UnsignedDuplicateFieldPolicy}
     */
    public UnsignedDuplicateFieldPolicy getUnsignedDuplicateFieldPolicy() {
        return unsignedDuplicateFieldPolicy;
    }

    /**
     * Gets the lower-cased names of the fields expected once per message
     *
     * @return field names
     */
    public Set<String> getSingleInstanceFields() {
        return singleInstanceFields;
    }

    /**
     * Gets what happens to a signature whose l= tag leaves body octets unsigned
     *
     * @return {@link BodyLengthPolicy}
     */
    public BodyLengthPolicy getBodyLengthPolicy() {
        return bodyLengthPolicy;
    }

    private static BodyLengthPolicy defaultBodyLengthPolicy() {
        String value = System.getProperty(BODY_LENGTH_POLICY_PROPERTY);
        if (value == null) {
            return DEFAULT_BODY_LENGTH_POLICY;
        }
        try {
            return BodyLengthPolicy.valueOf(value.trim().toUpperCase(Locale.US));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid " + BODY_LENGTH_POLICY_PROPERTY + " value: " + value, e);
        }
    }

    private static UnsignedDuplicateFieldPolicy defaultUnsignedDuplicateFieldPolicy() {
        String value = System.getProperty(UNSIGNED_DUPLICATE_FIELD_POLICY_PROPERTY);
        if (value == null) {
            return DEFAULT_UNSIGNED_DUPLICATE_FIELD_POLICY;
        }
        try {
            return UnsignedDuplicateFieldPolicy.valueOf(value.trim().toUpperCase(Locale.US));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid " + UNSIGNED_DUPLICATE_FIELD_POLICY_PROPERTY + " value: " + value, e);
        }
    }

    /**
     * Gets current PublicKeyRecordRetriever instance
     *
     * @return {@link PublicKeyRecordRetriever}
     */
    public PublicKeyRecordRetriever getPublicKeyRecordRetriever() {
        return publicKeyRecordRetriever;
    }

    /**
     * Gets current dns resolver
     *
     * @return {@link Resolver}
     */
    public Resolver getDnsResolver() {
        return dnsResolver;
    }
}
