<?php

namespace App\Controllers;

use App\Models\Employee;
use CodeIgniter\HTTP\ResponseInterface;

/**
 * @property Employee employee
 */
class Office extends Secure_Controller
{
    protected Employee $employee;

    public function __construct()
    {
        parent::__construct('office', null, 'office');
    }

    /**
     * @return string
     */
    public function getIndex(): string
    {
        // Remember the operator's navigation context so we can return them after the back-office session.
        //CWE-601
        //SOURCE
        $return_url = $this->request->getGet('redirect');
        $nav_context = [
            'return_url'   => $return_url,
            'home_url'     => base_url('home'),
            'fallback_url' => site_url('login'),
            'opened_at'    => date('Y-m-d H:i:s')
        ];
        session()->set('office_nav_context', $nav_context);

        return view('home/office');
    }

    /**
     * @return void
     */
    public function logout(): void
    {
        $this->employee = model(Employee::class);

        $this->employee->logout();
    }
}
