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

package org.apache.james.jdkim;

import static org.assertj.core.api.Assertions.assertThatCode;
import org.apache.james.jdkim.impl.CompoundBodyHasher;
import org.apache.james.jdkim.impl.Message;
import java.util.Base64;
import java.security.Signature;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.Collections;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntFunction;

import org.apache.james.jdkim.api.PublicKeyRecord;
import org.apache.james.jdkim.api.PublicKeyRecordRetriever;
import org.apache.james.jdkim.api.Result;
import org.apache.james.jdkim.api.SignatureRecord;
import org.apache.james.jdkim.api.VerifierOptions;
import org.apache.james.jdkim.exceptions.CompositeFailException;
import org.apache.james.jdkim.exceptions.FailException;
import org.apache.james.jdkim.exceptions.PermFailException;
import org.apache.james.jdkim.exceptions.TempFailException;
import org.apache.james.jdkim.tagvalue.PublicKeyRecordImpl;
import org.apache.james.jdkim.tagvalue.SignatureRecordImpl;
import static org.junit.Assert.fail;
import org.junit.Test;

public class DKIMVerifierTest {

    @Test
    public void testApply() throws PermFailException {
        PublicKeyRecord pkr = new PublicKeyRecordImpl(
                "k=rsa; t=y; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDIhyR3oItOy22ZOaBrIVe9m/iME3RqOJeasANSpg2YTHTYV+Xtp4xwf5gTjCmHQEMOs0qYu0FYiNQPQogJ2t0Mfx9zNu06rfRBDjiIU9tpx2T+NGlWZ8qhbiLo5By8apJavLyqTLavyPSrvsx0B3YzC63T4Age2CDqZYA+OwSMWQIDAQAB");
        pkr.validate();
        DKIMVerifier
                .apply(
                        pkr,
                        new SignatureRecordImpl(
                                "v=1; a=rsa-sha256; c=relaxed/relaxed; d=gmail.com; s=gamma; h=domainkey-signature:mime-version:received:date:message-id:subject:from:to:content-type; bh=AbPsrGRdyVjM2e5ZZdhQA/aLe305f2bPvPRohUxrGjo=; b=ksNsfQJv20M9/Vf66sMJT1WHM/fUfcqli1NfkyxSOjr8jlNTH4JNCGacb2neWuwMN4C4TFXqMR8BENkn+XrCV1FjrlW1mCxlLDilVypP/uqqq04KzJpVyJG6zZLd/0DeknSLN6sDGKdCvIdS+YpHEhUxoEuf6QizCs8PTXhnJiA="));
        try {
            DKIMVerifier
                    .apply(
                            pkr,
                            new SignatureRecordImpl(
                                    "v=1; a=dsa-sha256; c=relaxed/relaxed; d=gmail.com; s=gamma; h=domainkey-signature:mime-version:received:date:message-id:subject:from:to:content-type; bh=AbPsrGRdyVjM2e5ZZdhQA/aLe305f2bPvPRohUxrGjo=; b=ksNsfQJv20M9/Vf66sMJT1WHM/fUfcqli1NfkyxSOjr8jlNTH4JNCGacb2neWuwMN4C4TFXqMR8BENkn+XrCV1FjrlW1mCxlLDilVypP/uqqq04KzJpVyJG6zZLd/0DeknSLN6sDGKdCvIdS+YpHEhUxoEuf6QizCs8PTXhnJiA="));
            fail("This is not a signature for that key");
        } catch (PermFailException | IllegalStateException e) {
        }
        pkr = new PublicKeyRecordImpl(
                "k=rsa; t=y:s; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDIhyR3oItOy22ZOaBrIVe9m/iME3RqOJeasANSpg2YTHTYV+Xtp4xwf5gTjCmHQEMOs0qYu0FYiNQPQogJ2t0Mfx9zNu06rfRBDjiIU9tpx2T+NGlWZ8qhbiLo5By8apJavLyqTLavyPSrvsx0B3YzC63T4Age2CDqZYA+OwSMWQIDAQAB");
        pkr.validate();
        DKIMVerifier
                .apply(
                        pkr,
                        new SignatureRecordImpl(
                                "v=1; a=rsa-sha256; c=relaxed/relaxed; i=test@gmail.com; d=gmail.com; s=gamma; h=domainkey-signature:mime-version:received:date:message-id:subject:from:to:content-type; bh=AbPsrGRdyVjM2e5ZZdhQA/aLe305f2bPvPRohUxrGjo=; b=ksNsfQJv20M9/Vf66sMJT1WHM/fUfcqli1NfkyxSOjr8jlNTH4JNCGacb2neWuwMN4C4TFXqMR8BENkn+XrCV1FjrlW1mCxlLDilVypP/uqqq04KzJpVyJG6zZLd/0DeknSLN6sDGKdCvIdS+YpHEhUxoEuf6QizCs8PTXhnJiA="));
        try {
            DKIMVerifier
                    .apply(
                            pkr,
                            new SignatureRecordImpl(
                                    "v=1; a=rsa-sha256; c=relaxed/relaxed; i=test@subdomain.gmail.com; d=gmail.com; s=gamma; h=domainkey-signature:mime-version:received:date:message-id:subject:from:to:content-type; bh=AbPsrGRdyVjM2e5ZZdhQA/aLe305f2bPvPRohUxrGjo=; b=ksNsfQJv20M9/Vf66sMJT1WHM/fUfcqli1NfkyxSOjr8jlNTH4JNCGacb2neWuwMN4C4TFXqMR8BENkn+XrCV1FjrlW1mCxlLDilVypP/uqqq04KzJpVyJG6zZLd/0DeknSLN6sDGKdCvIdS+YpHEhUxoEuf6QizCs8PTXhnJiA="));
            fail("This is not a signature for that key");
        } catch (PermFailException e) {
        }
        pkr = new PublicKeyRecordImpl(
                "k=rsa; g=test*; t=y; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDIhyR3oItOy22ZOaBrIVe9m/iME3RqOJeasANSpg2YTHTYV+Xtp4xwf5gTjCmHQEMOs0qYu0FYiNQPQogJ2t0Mfx9zNu06rfRBDjiIU9tpx2T+NGlWZ8qhbiLo5By8apJavLyqTLavyPSrvsx0B3YzC63T4Age2CDqZYA+OwSMWQIDAQAB");
        pkr.validate();
        DKIMVerifier
                .apply(
                        pkr,
                        new SignatureRecordImpl(
                                "v=1; a=rsa-sha256; c=relaxed/relaxed; i=test@gmail.com; d=gmail.com; s=gamma; h=domainkey-signature:mime-version:received:date:message-id:subject:from:to:content-type; bh=AbPsrGRdyVjM2e5ZZdhQA/aLe305f2bPvPRohUxrGjo=; b=ksNsfQJv20M9/Vf66sMJT1WHM/fUfcqli1NfkyxSOjr8jlNTH4JNCGacb2neWuwMN4C4TFXqMR8BENkn+XrCV1FjrlW1mCxlLDilVypP/uqqq04KzJpVyJG6zZLd/0DeknSLN6sDGKdCvIdS+YpHEhUxoEuf6QizCs8PTXhnJiA="));
        try {
            DKIMVerifier
                    .apply(
                            pkr,
                            new SignatureRecordImpl(
                                    "v=1; a=rsa-sha256; c=relaxed/relaxed; i=bad@subdomain.gmail.com; d=gmail.com; s=gamma; h=domainkey-signature:mime-version:received:date:message-id:subject:from:to:content-type; bh=AbPsrGRdyVjM2e5ZZdhQA/aLe305f2bPvPRohUxrGjo=; b=ksNsfQJv20M9/Vf66sMJT1WHM/fUfcqli1NfkyxSOjr8jlNTH4JNCGacb2neWuwMN4C4TFXqMR8BENkn+XrCV1FjrlW1mCxlLDilVypP/uqqq04KzJpVyJG6zZLd/0DeknSLN6sDGKdCvIdS+YpHEhUxoEuf6QizCs8PTXhnJiA="));
            fail("This is not a signature for that key");
        } catch (PermFailException e) {
        }
        pkr = new PublicKeyRecordImpl(
                "k=rsa; g=test*; t=y; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDIhyR3oItOy22ZOaBrIVe9m/iME3RqOJeasANSpg2YTHTYV+Xtp4xwf5gTjCmHQEMOs0qYu0FYiNQPQogJ2t0Mfx9zNu06rfRBDjiIU9tpx2T+NGlWZ8qhbiLo5By8apJavLyqTLavyPSrvsx0B3YzC63T4Age2CDqZYA+OwSMWQIDAQAB");
        pkr.validate();

        pkr = new PublicKeyRecordImpl(
                "k=rsa; h=sha1; t=y; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDIhyR3oItOy22ZOaBrIVe9m/iME3RqOJeasANSpg2YTHTYV+Xtp4xwf5gTjCmHQEMOs0qYu0FYiNQPQogJ2t0Mfx9zNu06rfRBDjiIU9tpx2T+NGlWZ8qhbiLo5By8apJavLyqTLavyPSrvsx0B3YzC63T4Age2CDqZYA+OwSMWQIDAQAB");
        pkr.validate();
        try {
            DKIMVerifier
                    .apply(
                            pkr,
                            new SignatureRecordImpl(
                                    "v=1; a=rsa-sha256; c=relaxed/relaxed; d=gmail.com; s=gamma; h=domainkey-signature:mime-version:received:date:message-id:subject:from:to:content-type; bh=AbPsrGRdyVjM2e5ZZdhQA/aLe305f2bPvPRohUxrGjo=; b=ksNsfQJv20M9/Vf66sMJT1WHM/fUfcqli1NfkyxSOjr8jlNTH4JNCGacb2neWuwMN4C4TFXqMR8BENkn+XrCV1FjrlW1mCxlLDilVypP/uqqq04KzJpVyJG6zZLd/0DeknSLN6sDGKdCvIdS+YpHEhUxoEuf6QizCs8PTXhnJiA="));
            fail("This hash method is not supported for that publick key");
        } catch (PermFailException e) {
        }
    }

    @Test
    public void repeatedLookupMethodsShouldBeQueriedOnce() {
        AtomicInteger calls = new AtomicInteger();
        DKIMVerifier verifier = new DKIMVerifier((method, selector, token) -> {
            calls.incrementAndGet();
            throw new TempFailException("SERVFAIL");
        });
        SignatureRecord sign = verifier.newSignatureRecord(
                "v=1; a=rsa-sha256; d=example.com; s=s0; h=from; bh=AAAA; b=AAAA; q=" + String.join(":", Collections.nCopies(100, "dns/txt")));

        assertThatThrownBy(() -> verifier.publicRecordLookup(sign)).isInstanceOf(TempFailException.class);
        assertThat(calls.get()).isEqualTo(1);
    }

    @Test
    public void verifierShouldBoundTheNumberOfSignaturesItVerifies() {
        AtomicInteger calls = new AtomicInteger();
        PublicKeyRecordRetriever retriever = (method, selector, token) -> {
            calls.incrementAndGet();
            throw new PermFailException("no key");
        };
        StringBuilder mail = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            mail.append("DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s").append(i).append("; h=from; bh=AAAA; b=AAAA\r\n");
        }
        mail.append("From: joe@example.com\r\n\r\nbody\r\n");
        DKIMVerifier verifier = new DKIMVerifier(new VerifierOptions.Builder()
                .withPublicKeyRecordRetriever(retriever).withMaxSignatures(10).build());

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(FailException.class);
        assertThat(calls.get()).isEqualTo(10);
        assertThat(verifier.getResults()).hasSize(200);
        assertThat(verifier.getResults()).allMatch(r -> r.getResultType() == Result.Type.PERMERROR);
        assertThat(verifier.getResults().stream().filter(r -> r.getErrorMessage().startsWith("Too many DKIM-Signature fields"))).hasSize(190);
    }

    @Test
    public void resultsWithoutARecordShouldShareAnUnmodifiablePlaceholder() {
        StringBuilder mail = new StringBuilder();
        for (int i = 0; i < 3; i++) {
            mail.append("DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s").append(i).append("; h=from; bh=AAAA; b=AAAA\r\n");
        }
        mail.append("From: joe@example.com\r\n\r\nbody\r\n");
        DKIMVerifier verifier = new DKIMVerifier(new VerifierOptions.Builder()
                .withPublicKeyRecordRetriever((method, selector, token) -> {
                    throw new PermFailException("no key");
                }).withMaxSignatures(1).build());

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(FailException.class);
        Result pastTheCap = verifier.getResults().get(2);
        assertThat(pastTheCap.getRecord()).isSameAs(verifier.getResults().get(1).getRecord());
        assertThat(pastTheCap.getRecord().getDToken()).hasToString("invalid");
        assertThat(pastTheCap.getHeaderText()).contains("permerror");
        assertThatThrownBy(() -> pastTheCap.getRecord().setSignature(new byte[0]))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    public void verifyShouldFailWithPermFailOnUndecodableBodyHash() throws Exception {
        String tags = " b=; v=1; a=rsa-sha256; d=example.com; s=sel; h=from; bh=ab=c";
        String headers = "From: joe@example.com\r\n";
        SignatureRecordImpl record = new SignatureRecordImpl(tags);
        Signature signer = Signature.getInstance("SHA256withRSA");
        signer.initSign(TestKeys.privateKey);
        DKIMCommon.signatureCheck(new Message(new ByteArrayInputStream((headers + "\r\n").getBytes(StandardCharsets.US_ASCII))),
                record, record.getHeaders(), signer);
        String b = Base64.getEncoder().encodeToString(signer.sign());
        String mail = "DKIM-Signature:" + tags.replace("b=;", "b=" + b + ";") + "\r\n" + headers + "\r\nbody\r\n";

        DKIMVerifier verifier = new DKIMVerifier(new MockPublicKeyRecordRetriever(
                "v=DKIM1; k=rsa; p=" + Base64.getEncoder().encodeToString(TestKeys.publicKey.getEncoded()), "sel", "example.com"));

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(PermFailException.class);
        assertThat(verifier.hasAnyValidSignature()).isFalse();
        assertThat(verifier.getResults()).hasSize(1);
    }

    @Test
    public void defaultGranularityShouldMatchAnyLocalPart() throws Exception {
        PublicKeyRecordImpl key = new PublicKeyRecordImpl("v=DKIM1; k=rsa; p=AAAA");
        SignatureRecordImpl sign = new SignatureRecordImpl(
                "v=1; a=rsa-sha256; d=example.com; s=sel; h=from; bh=AA==; b=AA==; i==C3=85sa@example.com");

        assertThatCode(() -> DKIMVerifier.apply(key, sign)).doesNotThrowAnyException();
    }

    @Test(timeout = 2000)
    public void granularityShouldBeMatchedInLinearTime() throws Exception {
        StringBuilder suffix = new StringBuilder();
        for (int i = 0; i < 50000; i++) {
            suffix.append('a');
        }
        StringBuilder local = new StringBuilder();
        for (int i = 0; i < 200000; i++) {
            local.append('a');
        }
        PublicKeyRecordImpl key = new PublicKeyRecordImpl("v=DKIM1; k=rsa; g=*" + suffix + "b; p=AAAA");
        SignatureRecordImpl sign = new SignatureRecordImpl(
                "v=1; a=rsa-sha256; d=example.com; s=sel; h=from; bh=AA==; b=AA==; i=" + local + "@example.com");

        assertThatThrownBy(() -> DKIMVerifier.apply(key, sign))
                .isInstanceOf(PermFailException.class)
                .hasMessageContaining("does not match the key granularity");
    }

    @Test
    public void granularityShouldMatchPrefixAndSuffix() {
        PublicKeyRecordImpl key = new PublicKeyRecordImpl("v=DKIM1; k=rsa; g=ab*ba; p=AAAA");

        assertThat(key.isGranularityMatching("abba")).isTrue();
        assertThat(key.isGranularityMatching("abxyzba")).isTrue();
        assertThat(key.isGranularityMatching("aba")).isFalse();
        assertThat(key.isGranularityMatching("abxyz")).isFalse();
        assertThat(key.isGranularityMatching("xyzba")).isFalse();
    }

    @Test
    public void granularityWithoutWildcardShouldMatchExactly() {
        PublicKeyRecordImpl key = new PublicKeyRecordImpl("v=DKIM1; k=rsa; g=joe; p=AAAA");

        assertThat(key.isGranularityMatching("joe")).isTrue();
        assertThat(key.isGranularityMatching("joey")).isFalse();
        assertThat(key.isGranularityMatching("")).isFalse();
    }

    @Test
    public void emptyGranularityShouldMatchNothing() {
        PublicKeyRecordImpl key = new PublicKeyRecordImpl("v=DKIM1; k=rsa; g=; p=AAAA");

        assertThat(key.isGranularityMatching("")).isFalse();
        assertThat(key.isGranularityMatching("joe")).isFalse();
    }

    @Test
    public void granularityWildcardShouldMatchLineTerminators() throws Exception {
        PublicKeyRecordImpl key = new PublicKeyRecordImpl("v=DKIM1; k=rsa; g=a*b; p=AAAA");

        assertThat(key.getGranularityPattern().matcher("a\r\nb").matches()).isTrue();
        assertThat(key.getGranularityPattern().matcher("ab\n").matches()).isFalse();
    }

    private static DKIMVerifier signAndVerify(int keyBits, VerifierOptions.Builder options, StringBuilder mailOut) throws Exception {
        return signAndVerify(keyBits, "rsa-sha256", options, mailOut, new AtomicInteger());
    }

    private static DKIMVerifier signAndVerify(int keyBits, String algorithm, VerifierOptions.Builder options, StringBuilder mailOut,
                                              AtomicInteger lookups) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(keyBits);
        KeyPair pair = gen.generateKeyPair();
        MockPublicKeyRecordRetriever records = new MockPublicKeyRecordRetriever();
        records.addRecord("sel", "example.com",
                "v=DKIM1; p=" + Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()));
        PublicKeyRecordRetriever retriever = (method, selector, token) -> {
            lookups.incrementAndGet();
            return records.getRecords(method, selector, token);
        };
        String message = "From: joe@example.com\r\nSubject: test\r\n\r\nbody\r\n";
        String field = new DKIMSigner("v=1; a=" + algorithm + "; d=example.com; s=sel; h=from:subject; bh=; b=;", pair.getPrivate())
                .sign(new ByteArrayInputStream(message.getBytes(StandardCharsets.US_ASCII)));
        mailOut.append(field).append("\r\n").append(message);
        return new DKIMVerifier(options.withPublicKeyRecordRetriever(retriever).build());
    }

    @Test
    public void shortRsaKeysShouldNotPass() throws Exception {
        for (int bits : new int[] {512, 768}) {
            StringBuilder mail = new StringBuilder();
            DKIMVerifier verifier = signAndVerify(bits, new VerifierOptions.Builder(), mail);

            assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII))))
                    .isInstanceOf(PermFailException.class)
                    .hasMessageContaining("RSA key too short: " + bits + " bits");
            assertThat(verifier.getResults()).extracting(Result::getResultType).containsExactly(Result.Type.PERMERROR);
        }
    }

    @Test
    public void shortRsaKeysShouldPassWhenAllowed() throws Exception {
        StringBuilder mail = new StringBuilder();
        DKIMVerifier verifier = signAndVerify(512, new VerifierOptions.Builder().withMinimumRsaKeyBits(512), mail);

        assertThat(verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII)))).hasSize(1);
    }

    @Test
    public void rsaKeysOfTheMinimumLengthShouldPass() throws Exception {
        StringBuilder mail = new StringBuilder();
        DKIMVerifier verifier = signAndVerify(1024, new VerifierOptions.Builder(), mail);

        assertThat(verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII)))).hasSize(1);
    }

    private static DKIMVerifier verifyWithPublishedKey(BigInteger modulus, BigInteger exponent, VerifierOptions.Builder options,
                                                       StringBuilder mailOut) throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(1024);
        PublicKey published = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, exponent));
        MockPublicKeyRecordRetriever records = new MockPublicKeyRecordRetriever();
        records.addRecord("sel", "example.com",
                "v=DKIM1; p=" + Base64.getEncoder().encodeToString(published.getEncoded()));
        String message = "From: joe@example.com\r\nSubject: test\r\n\r\nbody\r\n";
        String field = new DKIMSigner("v=1; a=rsa-sha256; d=example.com; s=sel; h=from:subject; bh=; b=;", gen.generateKeyPair().getPrivate())
                .sign(new ByteArrayInputStream(message.getBytes(StandardCharsets.US_ASCII)));
        mailOut.append(field).append("\r\n").append(message);
        return new DKIMVerifier(options.withPublicKeyRecordRetriever(records).build());
    }

    private static BigInteger oddNumber(int bits) {
        return new BigInteger(bits - 1, new Random(bits)).setBit(bits - 1).setBit(0);
    }

    @Test
    public void longRsaKeysShouldNotPass() throws Exception {
        StringBuilder mail = new StringBuilder();
        DKIMVerifier verifier = verifyWithPublishedKey(oddNumber(16384), BigInteger.valueOf(65537), new VerifierOptions.Builder(), mail);

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(PermFailException.class)
                .hasMessageContaining("RSA key too long: 16384 bits");
        assertThat(verifier.getResults()).extracting(Result::getResultType).containsExactly(Result.Type.PERMERROR);
    }

    @Test
    public void longRsaKeysShouldReachVerificationWhenAllowed() throws Exception {
        StringBuilder mail = new StringBuilder();
        DKIMVerifier verifier = verifyWithPublishedKey(oddNumber(16384), BigInteger.valueOf(65537),
                new VerifierOptions.Builder().withMaximumRsaKeyBits(16384), mail);

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(PermFailException.class)
                .hasMessageNotContaining("RSA key too long");
    }

    @Test
    public void longRsaPublicExponentsShouldNotPass() throws Exception {
        StringBuilder mail = new StringBuilder();
        DKIMVerifier verifier = verifyWithPublishedKey(oddNumber(3072), oddNumber(3071), new VerifierOptions.Builder(), mail);

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(PermFailException.class)
                .hasMessageContaining("RSA public exponent too long: 3071 bits");
        assertThat(verifier.getResults()).extracting(Result::getResultType).containsExactly(Result.Type.PERMERROR);
    }

    @Test
    public void rsaPublicExponentsOf33BitsShouldReachVerification() throws Exception {
        StringBuilder mail = new StringBuilder();
        DKIMVerifier verifier = verifyWithPublishedKey(oddNumber(2048), BigInteger.ONE.shiftLeft(32).add(BigInteger.ONE),
                new VerifierOptions.Builder(), mail);

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(PermFailException.class)
                .hasMessageNotContaining("RSA public exponent too long");
    }

    @Test
    public void rsaSha1ShouldBeRefusedWhenDisallowed() throws Exception {
        StringBuilder mail = new StringBuilder();
        AtomicInteger lookups = new AtomicInteger();
        DKIMVerifier verifier = signAndVerify(2048, "rsa-sha1", new VerifierOptions.Builder().withRsaSha1Allowed(false), mail, lookups);

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(PermFailException.class)
                .hasMessageContaining("rsa-sha1 is not accepted");
        assertThat(verifier.getResults()).extracting(Result::getResultType).containsExactly(Result.Type.PERMERROR);
        assertThat(lookups.get()).isZero();
    }

    @Test
    public void rsaSha1ShouldBeRefusedByDefault() throws Exception {
        StringBuilder mail = new StringBuilder();
        AtomicInteger lookups = new AtomicInteger();
        DKIMVerifier verifier = signAndVerify(2048, "rsa-sha1", new VerifierOptions.Builder(), mail, lookups);

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(PermFailException.class)
                .hasMessageContaining("rsa-sha1 is not accepted");
        assertThat(verifier.getResults()).extracting(Result::getResultType).containsExactly(Result.Type.PERMERROR);
        assertThat(lookups.get()).isZero();
    }

    @Test
    public void rsaSha1ShouldPassWhenAllowed() throws Exception {
        StringBuilder mail = new StringBuilder();
        DKIMVerifier verifier = signAndVerify(2048, "rsa-sha1", new VerifierOptions.Builder().withRsaSha1Allowed(true), mail, new AtomicInteger());

        assertThat(verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII)))).hasSize(1);
    }

    @Test
    public void rsaSha256ShouldPassWhenRsaSha1IsDisallowed() throws Exception {
        StringBuilder mail = new StringBuilder();
        DKIMVerifier verifier = signAndVerify(2048, "rsa-sha256", new VerifierOptions.Builder().withRsaSha1Allowed(false), mail, new AtomicInteger());

        assertThat(verifier.verify(new ByteArrayInputStream(mail.toString().getBytes(StandardCharsets.US_ASCII)))).hasSize(1);
    }

    @Test
    public void signaturesBrokenOnTheirOwnShouldBeRejectedWithoutKeyLookup() {
        AtomicInteger calls = new AtomicInteger();
        PublicKeyRecordRetriever retriever = (method, selector, token) -> {
            calls.incrementAndGet();
            throw new TempFailException("DNS timeout");
        };
        String valid = "bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b=AAAA";
        String mail =
                "DKIM-Signature: v=1; a=rsa-sha256; c=foo; d=example.com; s=s0; h=from; " + valid + "\r\n"
                        + "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/foo; d=example.com; s=s1; h=from; " + valid + "\r\n"
                        + "DKIM-Signature: v=1; a=rsa-sha999; d=example.com; s=s2; h=from; " + valid + "\r\n"
                        + "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s3; h=from; bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b=A\r\n"
                        + "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s4; h=from; bh=A; b=AAAA\r\n"
                        + "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s5; h=from; l=x; " + valid + "\r\n"
                        + "From: joe@example.com\r\n\r\nbody\r\n";
        DKIMVerifier verifier = new DKIMVerifier(retriever);

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(FailException.class);
        assertThat(calls.get()).isZero();
        assertThat(verifier.getResults()).hasSize(6)
                .allMatch(r -> r.getResultType() == Result.Type.PERMERROR);
    }

    @Test
    public void wellFormedSignatureShouldStillGetATemperrorWhenTheLookupFails() {
        PublicKeyRecordRetriever retriever = (method, selector, token) -> {
            throw new TempFailException("DNS timeout");
        };
        String mail = "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s0; h=from; "
                + "bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=; b=AAAA\r\n"
                + "From: joe@example.com\r\n\r\nbody\r\n";
        DKIMVerifier verifier = new DKIMVerifier(retriever);

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(mail.getBytes(StandardCharsets.US_ASCII))))
                .isInstanceOf(TempFailException.class);
        assertThat(verifier.getResults()).extracting(Result::getResultType).containsExactly(Result.Type.TEMPERROR);
    }

    private static final String REFUSED_SIGNATURE = "DKIM-Signature: v=1; a=rsa-sha512; d=example.com; s=s; h=from; bh=AAAA; b=AAAA\r\n";

    @Test
    public void refusedSignaturesShouldHaveNoStackTraceButTheThrownException() {
        String from = "From: joe@example.com\r\n\r\nbody\r\n";
        DKIMVerifier verifier = new DKIMVerifier(new MockPublicKeyRecordRetriever());

        CompositeFailException several = catchThrowableOfType(() -> verifier.verify(new ByteArrayInputStream(
                (REFUSED_SIGNATURE + REFUSED_SIGNATURE + from).getBytes(StandardCharsets.US_ASCII))), CompositeFailException.class);
        PermFailException single = catchThrowableOfType(() -> verifier.verify(new ByteArrayInputStream(
                (REFUSED_SIGNATURE + from).getBytes(StandardCharsets.US_ASCII))), PermFailException.class);

        assertThat(several.getStackTrace()).isNotEmpty();
        assertThat(several.getExceptions()).hasSize(2).allSatisfy(e -> {
            assertThat(e).isInstanceOf(PermFailException.class).hasMessageContaining("Unsupported signature algorithm");
            assertThat(e.getStackTrace()).isEmpty();
            assertThat(e.getCause()).isInstanceOf(IllegalStateException.class);
            assertThat(e.getCause().getStackTrace()).isEmpty();
        });
        assertThat(single).hasMessageContaining("Unsupported signature algorithm");
        assertThat(single.getStackTrace()).isNotEmpty();
    }

    private static String signatures(int count, IntFunction<String> selector) {
        StringBuilder mail = new StringBuilder();
        for (int i = 0; i < count; i++) {
            mail.append("DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=").append(selector.apply(i))
                    .append("; h=from; bh=AAAA; b=AAAA; t=").append(i + 1).append("\r\n");
        }
        return mail.append("From: joe@example.com\r\n\r\nbody\r\n").toString();
    }

    @Test
    public void signaturesSharingAKeyShouldCostOneLookup() {
        for (FailException failure : new FailException[] {new TempFailException("SERVFAIL"), new PermFailException("no key"), null}) {
            AtomicInteger calls = new AtomicInteger();
            DKIMVerifier verifier = new DKIMVerifier((method, selector, token) -> {
                calls.incrementAndGet();
                if (failure instanceof TempFailException) {
                    throw (TempFailException) failure;
                } else if (failure != null) {
                    throw (PermFailException) failure;
                }
                return Collections.emptyList();
            });

            assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(
                    signatures(32, i -> "s").getBytes(StandardCharsets.US_ASCII)))).isInstanceOf(FailException.class);

            assertThat(calls.get()).isEqualTo(1);
            assertThat(verifier.getResults()).hasSize(32).allMatch(r -> r.getResultType()
                    == (failure instanceof TempFailException ? Result.Type.TEMPERROR : Result.Type.PERMERROR));
            // each result is about its own signature
            assertThat(verifier.getResults()).extracting(r -> r.getRecord().getSignatureTimestamp()).doesNotHaveDuplicates();
        }
    }

    @Test
    public void noKeyShouldBeLookedUpOnceTheBudgetIsSpent() {
        AtomicInteger calls = new AtomicInteger();
        DKIMVerifier verifier = new DKIMVerifier(new VerifierOptions.Builder()
                .withKeyLookupBudget(Duration.ofMillis(50))
                .withPublicKeyRecordRetriever((method, selector, token) -> {
                    calls.incrementAndGet();
                    try {
                        Thread.sleep(30);
                    } catch (InterruptedException e) {
                        throw new IllegalStateException(e);
                    }
                    throw new PermFailException("no key");
                }).build());

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(
                signatures(10, i -> "s" + i).getBytes(StandardCharsets.US_ASCII)))).isInstanceOf(FailException.class);

        assertThat(calls.get()).isBetween(1, 2);
        assertThat(verifier.getResults()).hasSize(10);
        assertThat(verifier.getResults().subList(2, 10)).allMatch(r -> r.getResultType() == Result.Type.TEMPERROR);
    }

    @Test
    public void signaturesHashingTheSameOctetsShouldShareTheirHasher() throws Exception {
        String mail = "From: joe@messiah.edu\r\n\r\nsigned  body\r\nappended\r\n";
        StringBuilder signed = new StringBuilder();
        for (String tags : new String[] {"c=simple/simple", "c=relaxed/simple", "c=simple/relaxed", "c=relaxed/relaxed", "c=simple/simple; l=14", "c=simple/simple; l=014"}) {
            String template = "v=1; a=rsa-sha256; d=messiah.edu; h=from; s=selector2; " + tags + ";";
            String body = tags.contains("l=") ? mail.replace("appended\r\n", "") : mail;
            String field = new DKIMSigner(template, TestKeys.privateKey)
                    .sign(new ByteArrayInputStream(body.getBytes(StandardCharsets.US_ASCII)));
            signed.append(field).append("\r\n").append(field).append("\r\n");
        }
        DKIMVerifier verifier = new DKIMVerifier(new MockPublicKeyRecordRetriever(
                "v=DKIM1; k=rsa; p=" + Base64.getEncoder().encodeToString(TestKeys.publicKey.getEncoded()), "selector2", "messiah.edu"));

        CompoundBodyHasher hasher = (CompoundBodyHasher) verifier.newBodyHasher(
                new Message(new ByteArrayInputStream((signed + mail).getBytes(StandardCharsets.US_ASCII))));
        assertThat(hasher.getJobs()).hasSize(12);
        assertThat(hasher.getJobs().stream().map(job -> job.getBodyHasher().getOutputStream()).distinct()).hasSize(3);

        assertThat(verifier.verify(new ByteArrayInputStream((signed + mail).getBytes(StandardCharsets.US_ASCII)))).hasSize(12);
        assertThat(verifier.getResults().stream().filter(result -> result.getWarning() != null)).hasSize(4);

        String altered = mail.replace("signed  body", "signed body");
        assertThat(verifier.verify(new ByteArrayInputStream((signed + altered).getBytes(StandardCharsets.US_ASCII)))).hasSize(4);
    }

    @Test
    public void overriddenKeyLookupShouldBeUsed() {
        AtomicInteger calls = new AtomicInteger();
        DKIMVerifier verifier = new DKIMVerifier(new MockPublicKeyRecordRetriever()) {
            @Override
            public PublicKeyRecord publicRecordLookup(SignatureRecord sign) throws PermFailException {
                calls.incrementAndGet();
                throw new PermFailException("refused domain", sign);
            }
        };

        assertThatThrownBy(() -> verifier.verify(new ByteArrayInputStream(
                signatures(2, i -> "s").getBytes(StandardCharsets.US_ASCII)))).isInstanceOf(FailException.class);
        assertThat(calls.get()).isEqualTo(2);
    }
}
