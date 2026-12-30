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
import java.util.Objects;

/**
 * Digests the canonical form of the body written to it (RFC 6376 sections 3.4.3 and 3.4.4), up to the l= limit,
 * in one pass: the canonical octets go straight to the block handed to the digest. Gives the octets of
 * SimpleBodyCanonicalizer or RelaxedBodyCanonicalizer, then LimitedOutputStream.
 */
class BodyDigestOutputStream extends OutputStream {

    static final int BLOCK_SIZE = 4096;
    // what one step of write may append: a SP and an octet, or a CRLF
    private static final int STEP = 2;
    private static final int LAST_STEP = BLOCK_SIZE - STEP;

    private final MessageDigest digest;
    private final boolean relaxed;
    // The octets from this one on are canonical as they are, wherever they are. Those below are WSP (relaxed only),
    // CR and LF, along with control characters, which are ordinary content too.
    private final int firstOrdinary;

    // canonical octets the digest did not get yet
    private final byte[] block = new byte[BLOCK_SIZE];
    private int count;
    // canonical octets the l= limit still allows
    private long allowed;
    private long dropped;

    // WSP read but not written yet: dropped if the line ends there
    private boolean pendingSpaces;
    // CRLFs read but not written yet: only the trailing ones are dropped
    private long pendingLineEnds;
    // the last octet written was a CR: the next one tells whether it ends the line
    private boolean afterCR;
    // the digest got octets, or would have without the l= limit
    private boolean digested;
    private boolean closed;

    /**
     * @param limit the number of canonical octets to digest, -1 for all of them
     */
    BodyDigestOutputStream(MessageDigest digest, boolean relaxed, int limit) {
        this.digest = digest;
        this.relaxed = relaxed;
        this.firstOrdinary = relaxed ? ' ' + 1 : '\r' + 1;
        this.allowed = limit == -1 ? Long.MAX_VALUE : limit;
    }

    @Override
    public void write(int b) {
        write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] b, int off, int len) {
        Objects.checkFromIndexSize(off, len, b.length);
        if (len == 0) {
            return;
        }
        int i = off;
        int end = off + len;
        if (afterCR) {
            afterCR = false;
            if (b[i] == '\n') {
                endLine();
                i++;
            } else {
                appendContent('\r');
            }
        }
        byte[] block = this.block;
        int n = count;
        while (i < end) {
            if (n > LAST_STEP) {
                digest(n);
                n = 0;
            }
            if (!pendingSpaces && pendingLineEnds == 0) {
                byte c = b[i];
                boolean spaces = false;
                if (relaxed && isWsp(c)) {
                    do {
                        i++;
                    } while (i < end && isWsp(b[i]));
                    if (i == end) {
                        pendingSpaces = true;
                        break;
                    }
                    c = b[i];
                    spaces = true;
                }
                if (c != '\r' && c != '\n') {
                    if (spaces) {
                        block[n++] = ' ';
                    }
                    block[n++] = c;
                    i++;
                    continue;
                }
                if (c == '\r' && i + 2 < end && b[i + 1] == '\n' && isOrdinary(b[i + 2])) {
                    block[n++] = '\r';
                    block[n++] = '\n';
                    i += 2;
                    continue;
                }
                pendingSpaces = spaces;
            }
            byte c = b[i++];
            if (relaxed && isWsp(c)) {
                pendingSpaces = true;
            } else if (c == '\r' && i == end) {
                afterCR = true;
            } else if (c == '\r' && b[i] == '\n') {
                i++;
                endLine();
            } else {
                count = n;
                appendContent(c);
                n = count;
            }
        }
        count = n;
    }

    private static boolean isWsp(byte b) {
        return b == ' ' || b == '\t';
    }

    private boolean isOrdinary(byte b) {
        return (b & 0xFF) >= firstOrdinary;
    }

    private void endLine() {
        // whitespace at the end of a line is ignored
        pendingSpaces = false;
        pendingLineEnds++;
    }

    private void appendContent(int b) {
        appendPending();
        block[count++] = (byte) b;
    }

    /**
     * Appends what was kept until content follows it. Leaves room for one more octet.
     */
    private void appendPending() {
        while (pendingLineEnds > 0) {
            appendCRLF();
            pendingLineEnds--;
        }
        if (count > LAST_STEP) {
            digest(count);
        }
        if (pendingSpaces) {
            pendingSpaces = false;
            block[count++] = ' ';
        }
    }

    private void appendCRLF() {
        if (count > LAST_STEP) {
            digest(count);
        }
        block[count++] = '\r';
        block[count++] = '\n';
    }

    /**
     * Hands the first octets of the block to the digest, as far as the l= limit allows, and empties the block.
     */
    private void digest(int length) {
        int kept = (int) Math.min(length, allowed);
        digest.update(block, 0, kept);
        allowed -= kept;
        dropped += length - kept;
        digested |= length > 0;
        count = 0;
    }

    /**
     * Ends the body. The octets written afterwards would not be in the digest as they should.
     */
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        // no line end follows them: they are content
        if (pendingSpaces) {
            appendPending();
        }
        if (afterCR) {
            appendContent('\r');
        }
        // The trailing empty lines are dropped, and the last line ends with a CRLF. An empty body is a CRLF for
        // simple, nothing for relaxed.
        if (!relaxed || digested || count > 0) {
            appendCRLF();
        }
        digest(count);
    }

    /**
     * @return the canonical octets past the l= limit, once the stream is closed
     */
    long getDroppedOctets() {
        return dropped;
    }

    /**
     * @return the digest, once the stream is closed. To be called once.
     */
    byte[] getDigest() {
        return digest.digest();
    }
}
