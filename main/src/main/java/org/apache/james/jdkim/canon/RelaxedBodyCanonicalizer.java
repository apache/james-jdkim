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

package org.apache.james.jdkim.canon;

import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;

/**
 * Implements Relaxed canonicalization for the body as defined in RFC4871 -
 * 3.4.4. The "relaxed" Body Canonicalization Algorithm
 */
public class RelaxedBodyCanonicalizer extends FilterOutputStream {

    // the "out" of this filter
    private final SimpleBodyCanonicalizer simple;
    private boolean pendingSpaces;
    // a CR was read: WSP before it is dropped only if it ends the line
    private boolean pendingCR;

    public RelaxedBodyCanonicalizer(OutputStream out) {
        this(new SimpleBodyCanonicalizer(out, true));
    }

    private RelaxedBodyCanonicalizer(SimpleBodyCanonicalizer simple) {
        super(simple);
        this.simple = simple;
        pendingSpaces = false;
    }

    public void write(byte[] buffer, int off, int len) throws IOException {
        int end = off + len;
        int k = off;
        while (k < end) {
            byte c = buffer[k];
            if (pendingCR) {
                if (c == '\n') {
                    endLine();
                } else {
                    write(c);
                }
                k++;
            } else if (c == '\r') {
                pendingCR = true;
                k++;
            } else if (isWsp(c)) {
                // a run of WSP is a single SP, or nothing at the end of a line
                pendingSpaces = true;
                do {
                    k++;
                } while (k < end && isWsp(buffer[k]));
            } else {
                // copy everything up to the next CR or WSP as is. A single SP followed by an octet that is neither
                // WSP nor CR is canonical already, so it is copied with the rest.
                int next = k + 1;
                while (next < end) {
                    byte n = buffer[next];
                    if (n == ' ' && next + 1 < end && isOrdinary(buffer[next + 1])) {
                        next += 2;
                    } else if (isOrdinary(n)) {
                        next++;
                    } else {
                        break;
                    }
                }
                flushSpaces();
                simple.writeWithoutCR(buffer, k, next - k);
                k = next;
            }
        }
    }

    private static boolean isWsp(byte b) {
        return b == ' ' || b == '\t';
    }

    /**
     * The LF after the pending CR was read: whitespace at the end of a line is ignored.
     */
    private void endLine() throws IOException {
        pendingCR = false;
        pendingSpaces = false;
        simple.writeCRLF();
    }

    private static boolean isOrdinary(byte b) {
        return b != ' ' && b != '\t' && b != '\r';
    }

    public void write(int b) throws IOException {
        // OutputStream#write(int): the 24 high-order bits are ignored
        b &= 0xFF;
        if (pendingCR) {
            if (b == '\n') {
                endLine();
                return;
            }
            pendingCR = false;
            // a lone CR does not end the line
            flushSpaces();
            out.write('\r');
        }
        if (b == ' ' || b == '\t') {
            pendingSpaces = true;
        } else if (b == '\r') {
            pendingCR = true;
        } else {
            flushSpaces();
            out.write(b);
        }
    }

    public void close() throws IOException {
        complete();
        super.close();
    }

    /**
     * Called internally to make sure we output the buffered whitespace if any.
     */
    private void complete() throws IOException {
        flushSpaces();
        if (pendingCR) {
            pendingCR = false;
            out.write('\r');
        }
    }

    private void flushSpaces() throws IOException {
        if (pendingSpaces) {
            out.write(' ');
            pendingSpaces = false;
        }
    }

}