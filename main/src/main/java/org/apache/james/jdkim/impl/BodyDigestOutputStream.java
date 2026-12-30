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
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.util.Objects;

/**
 * Digests the canonical form of the body written to it (RFC 6376 sections 3.4.3 and 3.4.4), up to the l= limit,
 * in one pass: the canonical octets go straight to the block handed to the digest. Gives the octets of
 * SimpleBodyCanonicalizer or RelaxedBodyCanonicalizer, then LimitedOutputStream.
 */
class BodyDigestOutputStream extends OutputStream {

    static final int BLOCK_SIZE = 4096;
    // what one step of write may append: a word up to its first line end or WSP, then a SP and an octet, or a CRLF
    private static final int STEP = Long.BYTES + 4;
    private static final int LAST_STEP = BLOCK_SIZE - STEP;

    private static final VarHandle WORD = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);
    private static final long ONES = 0x0101010101010101L;
    private static final long HIGH_BITS = 0x8080808080808080L;
    private static final long SPACES = ' ' * ONES;
    private static final long TABS = '\t' * ONES;
    private static final long CRS = '\r' * ONES;
    private static final long LFS = '\n' * ONES;
    // added to an octet without its high bit, sets that bit if the octet is above SP
    private static final long ABOVE_SPACE = (0x7F - ' ') * ONES;

    private final MessageDigest digest;
    private final boolean relaxed;
    // The octets from this one on are canonical as they are, wherever they are. Those below are WSP (relaxed only),
    // CR and LF, along with control characters, which are ordinary content too.
    private final int firstOrdinary;
    private final long firstOrdinaries;
    private boolean convertLineEnds;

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
    // The last octet written was a CR. Without conversion, the next octet tells whether it ends the line. With it,
    // the line end is counted already, and a LF is part of it.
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
        this.firstOrdinaries = firstOrdinary * ONES;
        this.allowed = limit == -1 ? Long.MAX_VALUE : limit;
    }

    /**
     * Until {@link #stopConvertingLineEnds()}, a lone CR and a lone LF end a line, as
     * {@link CrlfConvertingInputStream} has it. Otherwise they are ordinary content.
     *
     * @param ignoreLF true if the next octet, when it is a LF, belongs to a line end written already
     * @return false if this is not possible, as the last octet written is a CR
     */
    boolean convertLineEnds(boolean ignoreLF) {
        if (afterCR) {
            return false;
        }
        convertLineEnds = true;
        afterCR = ignoreLF;
        return true;
    }

    /**
     * @return true if the last octet written was a CR: a LF right after it belongs to the same line end
     */
    boolean stopConvertingLineEnds() {
        boolean ignoreLF = afterCR;
        convertLineEnds = false;
        afterCR = false;
        return ignoreLF;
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
            if (convertLineEnds) {
                if (b[i] == '\n') {
                    i++;
                }
            } else if (b[i] == '\n') {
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
                if (end - i >= Long.BYTES) {
                    long word = (long) WORD.get(b, i);
                    WORD.set(block, n, word);
                    int canonical = canonicalOctets(word);
                    i += canonical;
                    n += canonical;
                    if (canonical == Long.BYTES) {
                        continue;
                    }
                }
                byte c = b[i];
                boolean spaces = false;
                if (relaxed && isWsp(c)) {
                    i = skipWsp(b, i + 1, end);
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
                // a line of WSP only, or the indentation of a line
                i = skipWsp(b, i, end);
            } else if (c == '\r' && i == end) {
                afterCR = true;
                if (convertLineEnds) {
                    endLine();
                }
            } else if (c == '\r' && b[i] == '\n') {
                i++;
                endLine();
            } else if (convertLineEnds && (c == '\r' || c == '\n')) {
                endLine();
            } else {
                count = n;
                appendContent(c);
                n = count;
            }
        }
        count = n;
    }

    /**
     * @return how many of the first octets of the word are canonical as they are, whatever follows the word: those
     *         before the first line end or, for relaxed, before the first WSP but a SP that an octet above SP follows
     */
    private int canonicalOctets(long word) {
        // the high bit of an octet is set if it is below firstOrdinary; a borrow may set some above the first one
        if (((word - firstOrdinaries) & ~word & HIGH_BITS) == 0) {
            return Long.BYTES;
        }
        long stop = equal(word, CRS) | equal(word, LFS);
        if (relaxed) {
            long ordinary = ((word & ~HIGH_BITS) + ABOVE_SPACE | word) & HIGH_BITS;
            stop |= equal(word, TABS) | equal(word, SPACES) & ~(ordinary >>> Byte.SIZE);
        }
        return Long.numberOfTrailingZeros(stop) >>> 3;
    }

    /**
     * @return a word with the high bit of each octet that is the same in both words, and nothing else
     */
    private static long equal(long word, long other) {
        long difference = word ^ other;
        return ~((difference & ~HIGH_BITS) + ~HIGH_BITS | difference) & HIGH_BITS;
    }

    /**
     * @return the position of the first octet from i on that is not WSP, or end
     */
    private static int skipWsp(byte[] b, int i, int end) {
        if (i == end || !isWsp(b[i])) {
            return i;
        }
        while (end - i >= Long.BYTES) {
            long word = (long) WORD.get(b, i);
            if ((equal(word, SPACES) | equal(word, TABS)) != HIGH_BITS) {
                break;
            }
            i += Long.BYTES;
        }
        while (i < end && isWsp(b[i])) {
            i++;
        }
        return i;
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
