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

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Random;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import org.junit.Test;

public class TagSyntaxTest {

    private static final char[] ALPHABET = {'a', 'Z', '0', '9', '-', '_', '*', ':', '.', ' ', '\t', '\r', '\n', (char) 0x85, (char) 0xe9, (char) 0x660};

    private static void assertSameLanguage(String regex, Predicate<CharSequence> predicate) {
        Pattern pattern = Pattern.compile(regex);
        Random random = new Random(6376);
        for (int run = 0; run < 200000; run++) {
            // the first chars of the alphabet only, half of the time: most values are then valid
            int chars = random.nextBoolean() ? 5 : ALPHABET.length;
            StringBuilder sb = new StringBuilder();
            int length = random.nextInt(run % 100 == 0 ? 80 : 6);
            for (int i = 0; i < length; i++) {
                sb.append(ALPHABET[random.nextInt(chars)]);
            }
            assertThat(predicate.test(sb)).as("[%s]", sb).isEqualTo(pattern.matcher(sb).matches());
        }
        for (int length = 0; length < 80; length++) {
            String digits = "1".repeat(length);
            assertThat(predicate.test(digits)).as(digits).isEqualTo(pattern.matcher(digits).matches());
        }
    }

    @Test
    public void shouldAcceptTheSameValuesAsTheFormerPatterns() {
        assertSameLanguage("^[^: \r\n\t]+$", TagSyntax::isHeaderName);
        assertSameLanguage("^[a-zA-Z]([a-zA-Z0-9-]*[a-zA-Z0-9])?$", TagSyntax::isHyphenatedWord);
        assertSameLanguage("^(\\*|[a-zA-Z]([a-zA-Z0-9-]*[a-zA-Z0-9])?)$", TagSyntax::isServiceType);
        assertSameLanguage("^[0-9]{1,12}$", s -> TagSyntax.isDigits(s, 12));
        assertSameLanguage("^[0-9]{1,76}$", s -> TagSyntax.isDigits(s, 76));
        assertSameLanguage("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", s -> TagSyntax.isSubDomain(s, false));
        assertSameLanguage("[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", s -> TagSyntax.isSubDomain(s, true));
    }
}
