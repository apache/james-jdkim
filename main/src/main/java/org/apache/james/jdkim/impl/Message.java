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

import org.apache.james.jdkim.api.Headers;
import org.apache.james.mime4j.MimeException;
import org.apache.james.mime4j.io.MaxHeaderLengthLimitException;
import org.apache.james.mime4j.io.MaxHeaderLimitException;
import org.apache.james.mime4j.stream.MimeConfig;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The header of an entity (see RFC 2045).
 */
public class Message implements Headers {

    private final List<String> fields;
    private final Map<String, List<String>> fieldsByName;
    private final InputStream body;
    private boolean bodyTaken;

    /**
     * Reads the header of a message. Its body is not read, see {@link #getBodyInputStream()}.
     *
     * @param is the stream to read the message from.
     * @throws IOException     on I/O errors.
     * @throws MimeException  on MIME protocol violations, or when a parsing limit is exceeded.
     */
    public Message(InputStream is) throws IOException, MimeException {
        HeaderBlock header = HeaderBlock.read(new CrlfConvertingInputStream(is), MAX_HEADER_BLOCK_LENGTH);

        List<String> all = splitFields(new String(header.buffer(), 0, header.length(), StandardCharsets.ISO_8859_1));
        checkHeaderLimits(all);
        Map<String, List<String>> byName = new HashMap<>();
        for (String field : all) {
            byName.computeIfAbsent(rawName(field), name -> new ArrayList<>()).add(field);
        }
        byName.replaceAll((name, list) -> Collections.unmodifiableList(list));
        this.fields = Collections.unmodifiableList(all);
        this.fieldsByName = byName;
        this.body = header.body();
    }

    // The limits of mime4j's permissive profile on the whole header (16384 fields, 1 MB), which bound the memory it
    // takes. Its per-field limits are not applied: RFC 5322 sets none, and a To: listing a few thousand recipients
    // exceeds 64 KB.
    private static final int MAX_HEADER_COUNT = MimeConfig.PERMISSIVE.getMaxTotalHeaderCount();
    private static final long MAX_HEADER_LENGTH = MimeConfig.PERMISSIVE.getMaxTotalHeaderLen();
    /**
     * The longest header block these limits allow: they count neither the line end of each field nor the final
     * empty line.
     */
    private static final long MAX_HEADER_BLOCK_LENGTH = MAX_HEADER_COUNT <= 0 || MAX_HEADER_LENGTH <= 0
            ? Long.MAX_VALUE
            : MAX_HEADER_LENGTH + 2L * MAX_HEADER_COUNT + 2;

    private static void checkHeaderLimits(List<String> fields) throws MimeException {
        if (MAX_HEADER_COUNT > 0 && fields.size() > MAX_HEADER_COUNT) {
            throw new MaxHeaderLimitException("Maximum total header limit (" + MAX_HEADER_COUNT + ") exceeded");
        }
        long length = 0;
        for (String field : fields) {
            length += field.length();
        }
        if (MAX_HEADER_LENGTH > 0 && length > MAX_HEADER_LENGTH) {
            throw new MaxHeaderLengthLimitException("Maximum total header length limit (" + MAX_HEADER_LENGTH + ") exceeded");
        }
    }

    /**
     * Splits a CRLF-terminated header block into raw fields: a line starting
     * with WSP continues the previous field. mime4j would drop the fields whose
     * name it cannot parse, and normalize the others.
     *
     * @throws MimeException on a line that is neither a field nor a
     *                       continuation: DKIM cannot vouch for a header block
     *                       it does not see whole.
     */
    private static List<String> splitFields(String header) throws MimeException {
        List<String> all = new ArrayList<>();
        StringBuilder current = null;
        int start = 0;
        while (start < header.length()) {
            int end = header.indexOf("\r\n", start);
            if (end == -1) {
                end = header.length();
            }
            String line = header.substring(start, end);
            start = end + 2;
            if (line.isEmpty()) {
                // end of the header block
                break;
            }
            if (current != null && (line.charAt(0) == ' ' || line.charAt(0) == '\t')) {
                current.append("\r\n").append(line);
                continue;
            }
            addField(all, current);
            current = new StringBuilder(line);
        }
        addField(all, current);
        return all;
    }

    private static void addField(List<String> all, StringBuilder field) throws MimeException {
        if (field == null) {
            return;
        }
        int colon = field.indexOf(":");
        if (colon == -1 || field.charAt(0) == ' ' || field.charAt(0) == '\t') {
            throw new MimeException("Malformed header field: " + field);
        }
        int fold = field.indexOf("\r\n");
        if (fold != -1 && fold < colon) {
            // readers that unfold before they look for the name would see another name than rawName does
            throw new MimeException("Malformed header field, folded before its colon: " + field);
        }
        all.add(field.toString());
    }

    /**
     * The name DKIM matches against h= is the raw text before the colon,
     * without trailing WSP.
     */
    private static String rawName(String field) {
        int end = field.indexOf(':');
        while (end > 0 && (field.charAt(end - 1) == ' ' || field.charAt(end - 1) == '\t')) {
            end--;
        }
        return Headers.lowerCaseFieldName(field.substring(0, end));
    }

    /**
     * The body, with CRLF line ends. It is read from the stream the message was created with, as it is
     * consumed: it can be read once only, and before that stream is closed. Closing it does not close that
     * stream.
     *
     * @throws IllegalStateException on a second call: the body would be missing what was read already
     */
    public InputStream getBodyInputStream() {
        if (bodyTaken) {
            throw new IllegalStateException("The body of a message can be read once only");
        }
        bodyTaken = true;
        return body;
    }

    /**
     * @see org.apache.james.jdkim.api.Headers#getFields()
     */
    public List<String> getFields() {
        return fields;
    }

    /**
     * @see org.apache.james.jdkim.api.Headers#getFields(java.lang.String)
     */
    public List<String> getFields(final String name) {
        return fieldsByName.getOrDefault(Headers.lowerCaseFieldName(name), Collections.emptyList());
    }

    /**
     * Return Header Object as String representation. Each headerline is
     * seperated by "\r\n"
     *
     * @return headers
     */
    public String toString() {
        return String.join("\r\n", fields);
    }

    /**
     * Does nothing: the message holds no resource but the stream it was created with, which its creator closes.
     */
    public void dispose() {
    }
}
