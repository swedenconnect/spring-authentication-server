/*
 * Copyright 2026 Sweden Connect
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;
import net.shibboleth.shared.xml.ParserPool;
import net.shibboleth.shared.xml.impl.BasicParserPool;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.w3c.dom.Document;

/**
 * Reports the limit for the number of attributes on an XML element that the parser pool of OpenSAML enforces, and where
 * it comes from. Run with {@code java -cp @/app/jib-classpath-file ElementAttributeLimit.java [<metadata URL>]}, since
 * the program is compiled against the libraries of the service.
 *
 * <p>
 * OpenSAML sets the limit on the parser factory of its pool, and a limit set there overrides both the system property
 * {@code jdk.xml.elementAttributeLimit} and the JAXP configuration file of the JVM. Its own setting is
 * {@code opensaml.config.xml.elementAttributeLimit}, and the limit is 30 unless that system property raises it. If a
 * URL is given, that document is read through the pool, the way a metadata resolver reads it.
 * </p>
 *
 * @author Per Fredrik Plars
 */
public class ElementAttributeLimit {

  /** The attribute that holds the limit on the parser factory. */
  private static final String LIMIT = "jdk.xml.elementAttributeLimit";

  /** The system property that OpenSAML reads the limit of its pool from. */
  private static final String OPENSAML_LIMIT = "opensaml.config.xml.elementAttributeLimit";

  public static void main(final String[] args) throws Exception {
    InitializationService.initialize();
    final ParserPool pool = Objects.requireNonNull(XMLObjectProviderRegistrySupport.getParserPool());

    System.out.println();
    System.out.println("java                 : " + System.getProperty("java.version"));
    System.out.println("JAVA_TOOL_OPTIONS    : " + text(System.getenv("JAVA_TOOL_OPTIONS")));
    System.out.println(OPENSAML_LIMIT + " : " + text(System.getProperty(OPENSAML_LIMIT)));
    System.out.println(LIMIT + "   : " + text(System.getProperty(LIMIT)) + " (system property)");
    System.out.println(LIMIT + "   : " + configuredLimit());
    System.out.println("the parser pool      : " + poolLimit(pool) + " (what OpenSAML enforces)");

    if (args.length > 0) {
      System.out.println();
      parse(pool, args[0]);
    }
  }

  /**
   * Returns the limit that the parser pool enforces.
   *
   * @param pool the parser pool
   * @return the limit, or a note that the pool does not set one
   */
  private static String poolLimit(final ParserPool pool) {
    if (pool instanceof final BasicParserPool basic) {
      final Object limit = basic.getBuilderAttributes().get(LIMIT);
      return limit != null ? String.valueOf(limit) : "no limit of its own";
    }
    return "unknown, the pool is a " + pool.getClass().getName();
  }

  /**
   * Reads the document at the given URL through the parser pool and reports the number of attributes on its root
   * element.
   *
   * @param pool the parser pool
   * @param url the URL
   */
  private static void parse(final ParserPool pool, final String url) {
    System.out.println("reading " + url);
    try (final InputStream stream = URI.create(url).toURL().openStream()) {
      final Document document = pool.parse(stream);
      System.out.println("  the root element has " + document.getDocumentElement().getAttributes().getLength()
          + " attributes, and the document was accepted");
    }
    catch (final Exception e) {
      System.out.println("  rejected: " + message(e));
    }
  }

  /**
   * Returns the message of the exception, or of the cause that carries one.
   *
   * @param e the exception
   * @return the message
   */
  private static String message(final Throwable e) {
    Throwable cause = e;
    while (cause.getCause() != null) {
      cause = cause.getCause();
    }
    return cause.getMessage();
  }

  /**
   * Returns the limit that the JAXP configuration file of this JVM sets, if it sets one.
   *
   * @return the line that sets the limit, or a note that no line does
   */
  private static String configuredLimit() {
    final Path file = Path.of(System.getProperty("java.home"), "conf", "jaxp.properties");
    try {
      final List<String> lines = Files.readAllLines(file);
      for (final String line : lines) {
        final String trimmed = line.trim();
        if (trimmed.startsWith(LIMIT)) {
          return trimmed.substring(trimmed.indexOf('=') + 1) + " (" + file + ")";
        }
      }
      return "no line sets it (" + file + ")";
    }
    catch (final IOException e) {
      return "could not be read (" + file + ")";
    }
  }

  /**
   * Returns the value, or a note that it is not set.
   *
   * @param value the value
   * @return the value, or a note that it is not set
   */
  private static String text(final String value) {
    return value != null ? value : "not set";
  }
}
