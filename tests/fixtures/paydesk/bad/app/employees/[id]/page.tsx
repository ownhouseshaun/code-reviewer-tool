import { getEmployee } from '@/lib/db';

export default async function EmployeePage({ params }: { params: { id: string } }) {
  const employee = await getEmployee(params.id);
  return (
    <main>
      <h1>{employee.name}</h1>
      <section dangerouslySetInnerHTML={{ __html: employee.notes }} />
    </main>
  );
}
