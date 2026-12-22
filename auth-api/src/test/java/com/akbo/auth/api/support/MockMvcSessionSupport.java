package com.akbo.auth.api.support;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.session.Session;
import org.springframework.session.SessionRepository;
import org.springframework.session.web.http.CookieHttpSessionIdResolver;
import org.springframework.session.web.http.CookieSerializer;
import org.springframework.session.web.http.HttpSessionIdResolver;
import org.springframework.session.web.http.SessionRepositoryFilter;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.util.WebUtils;

import java.util.List;
import java.util.Map;

/**
 * Lets MockMvc tests keep carrying a login session between requests with {@code
 * .session(mockHttpSession)} while the session itself lives in the Spring Session JDBC store.
 *
 * <p>The production {@link SessionRepositoryFilter} finds the session through the session cookie
 * and ignores the container session, which is all a {@link MockHttpSession} is. For MockMvc
 * requests this configuration therefore also keeps the stored session's id in the mock session
 * ({@link #STORED_SESSION_ID}): a request that carries no session cookie continues the stored
 * session that id names. Everything else is unchanged: the attributes are read from and written to
 * the database, the response still sets the real cookie, a request with a session cookie uses it,
 * and real HTTP requests use the cookie only. Invalidating the stored session invalidates the mock
 * session, like the container did.
 *
 * <p>Picked up by component scanning in every {@code @SpringBootTest} of this module.
 */
@Configuration(proxyBeanMethods = false)
public class MockMvcSessionSupport {

    /** Attribute of the mock session that names the stored session. */
    public static final String STORED_SESSION_ID = MockMvcSessionSupport.class.getName() + ".ID";

    @Bean
    static BeanPostProcessor mockMvcSessionIdResolver(
            final ObjectProvider<CookieSerializer> cookieSerializer) {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(final Object bean, final String name) {
                if (bean instanceof SessionRepositoryFilter<?> filter) {
                    final CookieHttpSessionIdResolver cookies = new CookieHttpSessionIdResolver();
                    cookieSerializer.ifAvailable(cookies::setCookieSerializer);
                    filter.setHttpSessionIdResolver(new MockSessionIdResolver(cookies));
                }
                return bean;
            }
        };
    }

    /** The id of the stored session a mock session carries, or {@code null}. */
    public static String storedId(final HttpSession session) {
        return session == null ? null : (String) session.getAttribute(STORED_SESSION_ID);
    }

    /** An attribute of the stored session a mock session carries. */
    public static <T> T storedAttribute(
            final SessionRepository<? extends Session> repository,
            final HttpSession session,
            final String name) {
        final String id = storedId(session);
        final Session stored = id == null ? null : repository.findById(id);
        return stored == null ? null : stored.getAttribute(name);
    }

    /** Sets an attribute of the stored session a mock session carries. */
    public static <S extends Session> void setStoredAttribute(
            final SessionRepository<S> repository,
            final HttpSession session,
            final String name,
            final Object value) {
        final S stored = repository.findById(storedId(session));
        stored.setAttribute(name, value);
        repository.save(stored);
    }

    /** Whether the stored session a mock session carries is a live login session of the account. */
    public static boolean isLoginSessionOf(
            final SessionRegistry registry, final HttpSession session, final String username) {
        final String id = storedId(session);
        return id != null
                && registry.getAllSessions(username, false).stream()
                        .anyMatch(information -> id.equals(information.getSessionId()));
    }

    /**
     * A mock session that carries a new stored session holding {@code attributes}, as if earlier
     * requests had put them there.
     */
    public static <S extends Session> MockHttpSession storedSession(
            final SessionRepository<S> repository, final Map<String, Object> attributes) {
        final S stored = repository.createSession();
        attributes.forEach(stored::setAttribute);
        repository.save(stored);
        final MockHttpSession session = new MockHttpSession();
        session.setAttribute(STORED_SESSION_ID, stored.getId());
        return session;
    }

    private static final class MockSessionIdResolver implements HttpSessionIdResolver {

        private final HttpSessionIdResolver cookies;

        private MockSessionIdResolver(final HttpSessionIdResolver cookies) {
            this.cookies = cookies;
        }

        @Override
        public List<String> resolveSessionIds(final HttpServletRequest request) {
            final List<String> fromCookie = cookies.resolveSessionIds(request);
            if (!fromCookie.isEmpty()) {
                return fromCookie;
            }
            final MockHttpServletRequest mock = mock(request);
            final String id = mock == null ? null : storedId(mock.getSession(false));
            return id == null ? List.of() : List.of(id);
        }

        @Override
        public void setSessionId(
                final HttpServletRequest request,
                final HttpServletResponse response,
                final String sessionId) {
            cookies.setSessionId(request, response, sessionId);
            final MockHttpServletRequest mock = mock(request);
            if (mock == null) {
                return;
            }
            final HttpSession current = mock.getSession(false);
            final String previous = storedId(current);
            // The previous stored session was invalidated rather than given a new id: the
            // container would have started a new session object.
            if (previous != null && !previous.equals(sessionId) && invalidated(request)) {
                current.invalidate();
            }
            mock.getSession(true).setAttribute(STORED_SESSION_ID, sessionId);
        }

        @Override
        public void expireSession(
                final HttpServletRequest request, final HttpServletResponse response) {
            cookies.expireSession(request, response);
            final MockHttpServletRequest mock = mock(request);
            final HttpSession current = mock == null ? null : mock.getSession(false);
            if (current != null && storedId(current) != null) {
                current.invalidate();
            }
        }

        /** Whether the request invalidated its session (Spring Session keeps this private). */
        private static boolean invalidated(final HttpServletRequest request) {
            return Boolean.TRUE.equals(
                    ReflectionTestUtils.getField(request, "requestedSessionInvalidated"));
        }

        private static MockHttpServletRequest mock(final HttpServletRequest request) {
            return WebUtils.getNativeRequest(request, MockHttpServletRequest.class);
        }
    }
}
