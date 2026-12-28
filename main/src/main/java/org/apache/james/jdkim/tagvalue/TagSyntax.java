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

package org.apache.james.jdkim.tagvalue;

/**
 * The simple productions of the RFC 6376 grammar, as loops over the chars: they are checked for each entry of each
 * list of each record.
 */
final class TagSyntax {

    private static final int MAX_LABEL_LENGTH = 63;

    private TagSyntax() {
    }

    /**
     * hdr-name, more permissive than the ftext of RFC 5322: anything but ":", SP, HTAB, CR and LF.
     */
    static boolean isHeaderName(CharSequence s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == ':' || c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                return false;
            }
        }
        return s.length() > 0;
    }

    /**
     * SPEC: hyphenated-word = ALPHA [ *(ALPHA / DIGIT / "-") (ALPHA / DIGIT) ]
     */
    static boolean isHyphenatedWord(CharSequence s) {
        int length = s.length();
        if (length == 0 || !isAlpha(s.charAt(0)) || s.charAt(length - 1) == '-') {
            return false;
        }
        for (int i = 1; i < length; i++) {
            char c = s.charAt(i);
            if (!isAlphaDigit(c) && c != '-') {
                return false;
            }
        }
        return true;
    }

    /**
     * SPEC: key-s-tag-type = "email" / "*" / x-key-s-tag-type ; x-key-s-tag-type = hyphenated-word
     */
    static boolean isServiceType(CharSequence s) {
        return s.length() == 1 && s.charAt(0) == '*' || isHyphenatedWord(s);
    }

    /**
     * SPEC: 1*maxDIGIT
     */
    static boolean isDigits(CharSequence s, int max) {
        for (int i = 0; i < s.length(); i++) {
            if (!isDigit(s.charAt(i))) {
                return false;
            }
        }
        return s.length() > 0 && s.length() <= max;
    }

    /**
     * SPEC: sub-domain = Let-dig [Ldh-str] (RFC 5321), at most 63 octets (RFC 1035)
     *
     * @param underscore whether "_" is accepted wherever a letter is, as in some published selectors
     */
    static boolean isSubDomain(CharSequence s, boolean underscore) {
        int length = s.length();
        if (length == 0 || length > MAX_LABEL_LENGTH || s.charAt(0) == '-' || s.charAt(length - 1) == '-') {
            return false;
        }
        for (int i = 0; i < length; i++) {
            char c = s.charAt(i);
            if (!isAlphaDigit(c) && c != '-' && !(underscore && c == '_')) {
                return false;
            }
        }
        return true;
    }

    private static boolean isAlphaDigit(char c) {
        return isAlpha(c) || isDigit(c);
    }

    static boolean isAlpha(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }
}
