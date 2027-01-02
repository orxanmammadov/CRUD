<?php

namespace Backpack\CRUD\Tests\Feature;

use Backpack\CRUD\app\Http\Controllers\Auth\LoginController;
use Backpack\CRUD\Tests\config\CrudPanel\BaseDBCrudPanel;
use Backpack\CRUD\Tests\config\Models\User;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;
use Illuminate\Support\Timebox;
use Illuminate\Validation\ValidationException;

class LoginThrottleResponseTest extends BaseDBCrudPanel
{
    private function controller()
    {
        $user = User::findOrFail(1);
        $provider = $this->createStub(UserProvider::class);
        $provider->method('retrieveByCredentials')->willReturnCallback(
            fn ($credentials) => in_array($credentials['email'], ['first', 'alias'], true) ? $user : null
        );

        return new class($provider) extends LoginController
        {
            public int $attempts = 0;
            public bool $accept = false;
            protected int $maxAttempts = 2;

            public function __construct(private $provider)
            {
            }

            protected function guard()
            {
                return $this;
            }

            public function getProvider()
            {
                return $this->provider;
            }

            protected function attemptLogin(Request $request)
            {
                $this->attempts++;

                return $this->accept;
            }

            public function submit(string $login, string $ip = '127.0.0.1')
            {
                $request = Request::create('/', 'POST', ['email' => $login, 'password' => 'test'], [], [], ['REMOTE_ADDR' => $ip]);
                $request->setLaravelSession(app('session')->driver());
                $request->headers->set('Accept', 'application/json');

                try {
                    return [$this->login($request)->getStatusCode(), []];
                } catch (ValidationException $e) {
                    return [$e->status, $e->errors()];
                }
            }

            public function user()
            {
                return User::find(1);
            }
        };
    }

    public function test_private_limit_blocks_authentication_without_disclosing_the_provider_match()
    {
        $this->freezeTime();
        $controller = $this->controller();
        $failure = [422, ['email' => [trans('auth.failed')]]];
        $this->assertSame($failure, $controller->submit('first'));
        $this->assertSame($failure, $controller->submit('first'));
        $this->assertSame(429, $controller->submit('first')[0]);

        $this->travel(10)->seconds();
        for ($i = 0; $i < 2; $i++) {
            $this->assertSame($failure, $controller->submit('missing'));
            $attempts = $controller->attempts;
            $this->assertSame($failure, $controller->submit('alias'));
            $this->assertSame($attempts, $controller->attempts);
        }

        $public = $controller->submit('missing');
        $this->assertSame(429, $public[0]);
        $this->assertSame($public, $controller->submit('alias'));
        $this->assertNotSame($public, $controller->submit('first'));
    }

    public function test_private_and_ordinary_failures_share_a_timebox()
    {
        $controller = $this->controller();
        $controller->submit('first');
        $controller->submit('first');

        config(['auth.timebox_duration' => 300000]);
        $timebox = $this->createMock(Timebox::class);
        $timebox->expects($this->exactly(2))->method('call')
            ->with($this->isInstanceOf(\Closure::class), $this->greaterThanOrEqual(300000))
            ->willReturnCallback(fn ($callback) => $callback($timebox));
        $this->app->instance(Timebox::class, $timebox);

        $controller->submit('alias');
        $controller->submit('missing');
    }

    public function test_limits_are_isolated_by_ip_and_guard_and_expire()
    {
        $controller = $this->controller();
        $controller->submit('first');
        $controller->submit('first');
        $controller->accept = true;
        $this->assertSame(422, $controller->submit('alias')[0]);
        $this->assertSame(2, $controller->attempts);
        $this->assertSame(204, $controller->submit('first', '127.0.0.2')[0]);
        $guard = backpack_guard_name();
        config(['backpack.base.guard' => 'another']);
        $this->assertSame(204, $controller->submit('first')[0]);
        config(['backpack.base.guard' => $guard]);
        $this->assertSame(429, $controller->submit('first')[0]);
        $this->travel(61)->seconds();
        $this->assertSame(204, $controller->submit('alias')[0]);
        $this->assertSame(204, $controller->submit('first')[0]);
    }

    public function test_success_clears_both_counters()
    {
        $controller = $this->controller();
        $controller->submit('first');
        $controller->accept = true;
        $this->assertSame(204, $controller->submit('first')[0]);
        $controller->accept = false;
        $controller->submit('first');
        $controller->accept = true;
        $this->assertSame(204, $controller->submit('first')[0]);
    }
}
