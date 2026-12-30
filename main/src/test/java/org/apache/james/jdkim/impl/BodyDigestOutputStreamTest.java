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

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Random;

import org.apache.james.jdkim.canon.LimitedOutputStream;
import org.apache.james.jdkim.canon.RelaxedBodyCanonicalizer;
import org.apache.james.jdkim.canon.SimpleBodyCanonicalizer;
import org.junit.Test;

public class BodyDigestOutputStreamTest {

    private static final byte[][] TOKENS = {
            {'\r', '\n'}, {' '}, {'\t'}, {'a'}, {'b', 'c', 'd', 'e', 'f', 'g', 'h'}, {'\n'}, {'\r'},
            {0}, {0x0e}, {0x1f}, {'!'}, {0x7f}, {(byte) 0x80}, {(byte) 0xa0}, {(byte) 0xff}};

    /**
     * Its digest is what it was given.
     */
    private static class Recorder extends MessageDigest {
        private final ByteArrayOutputStream octets = new ByteArrayOutputStream();

        private Recorder() {
            super("recorder");
        }

        @Override
        protected void engineUpdate(byte b) {
            octets.write(b);
        }

        @Override
        protected void engineUpdate(byte[] b, int off, int len) {
            octets.write(b, off, len);
        }

        @Override
        protected byte[] engineDigest() {
            return octets.toByteArray();
        }

        @Override
        protected void engineReset() {
            octets.reset();
        }
    }

    private static byte[] randomBody(Random random, int tokens) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        // few kinds of octets make long runs of WSP and line ends likely, mostly words make them rare
        int kinds = new int[] {5, 7, TOKENS.length}[random.nextInt(3)];
        int words = random.nextInt(6);
        for (int i = 0; i < tokens; i++) {
            byte[] token = TOKENS[random.nextInt(6) < words ? 3 + random.nextInt(2) : random.nextInt(kinds)];
            body.write(token, 0, token.length);
        }
        return body.toByteArray();
    }

    private static InputStream chopped(byte[] data, Random random) {
        return new ByteArrayInputStream(data) {
            private final int max = 1 + random.nextInt(30);

            @Override
            public synchronized int read(byte[] b, int off, int len) {
                return super.read(b, off, Math.min(len, 1 + random.nextInt(max)));
            }
        };
    }

    private static void write(byte[] data, OutputStream out, Random random) throws IOException {
        int max = 1 + random.nextInt(30);
        int i = 0;
        while (i < data.length) {
            int len = Math.min(data.length - i, random.nextInt(max + 1));
            if (len == 1) {
                out.write(data[i]);
            } else {
                // the array goes on after the block, with what must not be read
                byte[] padded = new byte[len + 12];
                Arrays.fill(padded, (byte) (random.nextBoolean() ? '\n' : 'x'));
                System.arraycopy(data, i, padded, 3, len);
                out.write(padded, 3, len);
            }
            i += len;
        }
    }

    private static void assertSameAsCanonicalizers(byte[] body, Random random, boolean convertLineEnds) throws IOException {
        boolean relaxed = random.nextBoolean();
        int limit = random.nextInt(3) == 0 ? random.nextInt(body.length + 3) : -1;

        ByteArrayOutputStream expected = new ByteArrayOutputStream();
        LimitedOutputStream limited = new LimitedOutputStream(expected, limit == -1 ? Integer.MAX_VALUE : limit);
        OutputStream canonicalizer = relaxed ? new RelaxedBodyCanonicalizer(limited) : new SimpleBodyCanonicalizer(limited);
        BodyDigestOutputStream actual = new BodyDigestOutputStream(new Recorder(), relaxed, limit);
        if (convertLineEnds) {
            new CrlfConvertingInputStream(new ByteArrayInputStream(body)).transferTo(canonicalizer);
            CrlfConvertingInputStream in = new CrlfConvertingInputStream(chopped(body, random));
            // what is read before the transfer may end between a CR and its LF
            byte[] ahead = new byte[random.nextInt(6)];
            write(Arrays.copyOf(ahead, Math.max(0, in.read(ahead))), actual, random);
            in.transferTo(actual);
            // what is written after the transfer is not converted
            byte[] footer = randomBody(random, random.nextInt(4));
            canonicalizer.write(footer);
            write(footer, actual, random);
        } else {
            canonicalizer.write(body);
            write(body, actual, random);
        }
        canonicalizer.close();
        actual.close();

        assertThat(actual.getDigest()).as("relaxed %s, l=%s, body %s", relaxed, limit, Arrays.toString(body))
                .isEqualTo(expected.toByteArray());
        assertThat(actual.getDroppedOctets()).as("relaxed %s, l=%s, body %s", relaxed, limit, Arrays.toString(body))
                .isEqualTo(limited.getDroppedBytes());
    }

    @Test
    public void shouldDigestTheOctetsOfTheCanonicalizers() throws IOException {
        Random random = new Random(6376);
        for (int run = 0; run < 100000; run++) {
            assertSameAsCanonicalizers(randomBody(random, random.nextInt(40)), random, false);
        }
    }

    @Test
    public void shouldDigestTheOctetsOfTheCanonicalizersOverSeveralBlocks() throws IOException {
        Random random = new Random(4871);
        for (int run = 0; run < 1000; run++) {
            assertSameAsCanonicalizers(randomBody(random, 10000), random, run % 2 == 0);
        }
    }

    @Test
    public void shouldConvertTheLineEndsOfAMessageBody() throws IOException {
        Random random = new Random(5322);
        for (int run = 0; run < 100000; run++) {
            assertSameAsCanonicalizers(randomBody(random, random.nextInt(40)), random, true);
        }
    }

    @Test
    public void shouldKeepManyEmptyLinesOnlyWhenContentFollows() throws IOException {
        byte[] lines = "\r\n".repeat(10000).getBytes(StandardCharsets.US_ASCII);
        for (boolean relaxed : new boolean[] {true, false}) {
            BodyDigestOutputStream trailing = new BodyDigestOutputStream(new Recorder(), relaxed, -1);
            trailing.write(lines);
            trailing.close();
            assertThat(trailing.getDigest()).isEqualTo(relaxed ? new byte[0] : new byte[] {'\r', '\n'});

            BodyDigestOutputStream followed = new BodyDigestOutputStream(new Recorder(), relaxed, -1);
            followed.write(lines);
            followed.write('a');
            followed.close();
            assertThat(followed.getDigest()).hasSize(lines.length + 3).startsWith(lines);
        }
    }

    @Test
    public void closingTwiceShouldEndTheBodyOnce() {
        BodyDigestOutputStream out = new BodyDigestOutputStream(new Recorder(), true, -1);
        out.write('a');
        out.close();
        out.close();
        assertThat(out.getDigest()).containsExactly('a', '\r', '\n');
    }
}
