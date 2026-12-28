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

package org.apache.james.jdkim.impl;

import java.io.OutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;

import org.apache.james.jdkim.api.BodyHasher;
import org.apache.james.jdkim.api.SignatureRecord;
import org.apache.james.jdkim.canon.DebugOutputStream;
import org.apache.james.jdkim.canon.DigestOutputStream;
import org.apache.james.jdkim.canon.LimitedOutputStream;
import org.apache.james.jdkim.canon.RelaxedBodyCanonicalizer;
import org.apache.james.jdkim.canon.SimpleBodyCanonicalizer;
import org.apache.james.jdkim.exceptions.PermFailException;
import org.apache.james.jdkim.tagvalue.SignatureRecordImpl;

public class BodyHasherImpl implements BodyHasher {

    private static final boolean DEEP_DEBUG = false;
    private SignatureRecord sign;
    private DigestOutputStream digesterOS;
    private OutputStream out;
    private LimitedOutputStream limited;
    // what the digest depends on, besides the body
    private final List<Object> hashedOctets;
    // the hasher whose streams this one uses, itself unless hashLike was called
    private BodyHasherImpl hasher = this;
    private byte[] digest;

    public BodyHasherImpl(SignatureRecord sign) throws PermFailException {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance(SignatureRecordImpl.checkAlgorithm(sign).asMessageDigestAlgorithm());
        } catch (IllegalStateException e) {
            throw new PermFailException(e.getMessage(), sign, e);
        } catch (NoSuchAlgorithmException e) {
            throw new PermFailException("Unsupported algorythm: "
                    + sign.getHashAlgo(), sign, e);
        }

        int limit = sign.getBodyHashLimit();
        if (limit < -1) {
            throw new PermFailException("Invalid body length limit: " + limit, sign);
        }

        // TODO enhance this to use a lookup service.
        boolean relaxedBody = SignatureRecord.RELAXED.equals(sign
                .getBodyCanonicalisationMethod());

        if (!relaxedBody
                && !SignatureRecord.SIMPLE.equals(sign
                        .getBodyCanonicalisationMethod())) {
            throw new PermFailException(
                    "Unsupported body canonicalization method: "
                            + sign.getBodyCanonicalisationMethod(), sign);
        }

        DigestOutputStream dout = new DigestOutputStream(md);

        OutputStream out = dout;
        if (DEEP_DEBUG)
            out = new DebugOutputStream(out);
        out = prepareCanonicalizerOutputStream(limit, relaxedBody, out);

        this.hashedOctets = Arrays.asList(md.getAlgorithm(), relaxedBody, limit);
        this.sign = sign;
        this.digesterOS = dout;
        this.out = out;
    }

    private OutputStream prepareCanonicalizerOutputStream(int limit,
            boolean relaxedBody, OutputStream dout) {
        OutputStream out = dout;
        if (limit != -1) {
            limited = new LimitedOutputStream(out, limit);
            out = limited;
        }
        if (relaxedBody)
            out = new RelaxedBodyCanonicalizer(out);
        else
            out = new SimpleBodyCanonicalizer(out);
        return out;
    }

    /**
     * Hashers with equal values get the same digest from the same body: see {@link #hashLike(BodyHasherImpl)}.
     *
     * @return the hash algorithm, the body canonicalization and the l= limit
     */
    public List<Object> getHashedOctets() {
        return hashedOctets;
    }

    /**
     * Makes this hasher use the output stream and the digest of another one, so that the body is hashed once for
     * both. To be called before the body is written.
     *
     * @param other a hasher with the same {@link #getHashedOctets()}
     */
    public void hashLike(BodyHasherImpl other) {
        if (!hashedOctets.equals(other.hashedOctets)) {
            throw new IllegalArgumentException("Not the same body hash: " + hashedOctets + " and " + other.hashedOctets);
        }
        this.hasher = other.hasher;
    }

    /**
     * @see org.apache.james.jdkim.api.BodyHasher#getOutputStream()
     */
    public OutputStream getOutputStream() {
        return hasher.out;
    }

    public SignatureRecord getSignatureRecord() {
        return sign;
    }

    /**
     * The canonical body octets past the l= limit, which the body hash does not cover. Meaningful once the
     * body is written. The trailing empty lines that canonicalization removes are not counted.
     *
     * @return a number of octets, 0 when the signature has no l= tag
     */
    public long getUnsignedBodyOctets() {
        return hasher.limited == null ? 0 : hasher.limited.getDroppedBytes();
    }

    /**
     * @return the body hash, the same on each call. The body can not be written any more.
     */
    public byte[] getDigest() {
        if (hasher.digest == null) {
            hasher.digest = hasher.digesterOS.getDigest();
        }
        return hasher.digest.clone();
    }

}
